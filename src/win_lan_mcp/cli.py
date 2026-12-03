import argparse
import asyncio
import getpass
import ipaddress
import json
import socket
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

import psutil
from pydantic import ValidationError

from .client import bridge, check
from .discovery import discover
from .security import (
    ca_fingerprint,
    check_server_certificate,
    client_tls,
    generate_token,
    issue_certificates,
    token_digest,
)
from .server import serve
from .settings import (
    CERT_FILENAME,
    CONFIG_FILENAME,
    CONNECTION_FILENAME,
    DEFAULT_PORT,
    KEY_FILENAME,
    PRIVATE_RANGES,
    TOKEN,
    Endpoint,
    Pairing,
    PublicConnection,
    ServerSettings,
    pairing_path,
    save_json,
    server_dir,
)
from .windows import LocalConsole


def ipv4_interfaces():
    for name, addresses in psutil.net_if_addrs().items():
        for info in addresses:
            if info.family == socket.AF_INET and info.netmask:
                yield name, ipaddress.IPv4Interface(f"{info.address}/{info.netmask}")


def actual_network(settings: ServerSettings) -> str:
    for name, interface in ipv4_interfaces():
        if interface.ip == settings.endpoint.address and interface.network == settings.network:
            return name
    raise ValueError("Проверьте IPv4-адрес Windows и CIDR сети: такой локальный интерфейс не найден.")


def choose_lan() -> tuple[str, str]:
    choices = [
        (name, interface) for name, interface in ipv4_interfaces()
        if interface.network.prefixlen < 32
        and any(interface.network.subnet_of(private) for private in PRIVATE_RANGES)
    ]
    if not choices:
        raise ValueError("Для настройки нужен интерфейс с частным IPv4 и маской локальной сети.")
    for index, (name, interface) in enumerate(choices, start=1):
        print(f"{index}. {name}   IPv4 {interface.ip}   подсеть {interface.network}")
    choice = input("Введите номер интерфейса для подключения с Mac: ").strip()
    if choice not in {str(n) for n in range(1, len(choices) + 1)}:
        raise ValueError("Неверный номер интерфейса. Запустите init ещё раз.")
    interface = choices[int(choice) - 1][1]
    return str(interface.ip), str(interface.network)


def print_pairing(public: PublicConnection, directory: Path, token: str) -> None:
    print(f"Адрес: {public.endpoint.url}")
    print(f"ID сервера: {public.endpoint.server_id}")
    print(f"Публичный файл для Mac: {directory / CONNECTION_FILENAME}")
    print(f"Отпечаток CA SHA-256: {ca_fingerprint(public.ca_pem)}")
    print(f"Токен для Mac (сохраните в менеджере паролей): {token}")


def initialize(options, directory: Path) -> None:
    token = generate_token()
    endpoint = Endpoint(server_id=uuid4(), address=options.address, port=options.port)
    settings = ServerSettings(endpoint=endpoint, network=options.network, token_sha256=token_digest(token))
    interface = actual_network(settings)
    ca_pem, certificate, key = issue_certificates(endpoint)
    public = PublicConnection(endpoint=endpoint, ca_pem=ca_pem)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="win-lan-mcp-", dir=directory.parent) as temp:
        staging = Path(temp) / "state"
        staging.mkdir()
        (staging / CERT_FILENAME).write_bytes(certificate)
        (staging / KEY_FILENAME).write_bytes(key)
        save_json(staging / CONNECTION_FILENAME, public)
        save_json(staging / CONFIG_FILENAME, settings)
        staging.rename(directory)
    print(f"Сетевой интерфейс: {interface}. Подсеть: {settings.network}")
    print_pairing(public, directory, token)


def windows_command(options) -> None:
    allow_rdp = getattr(options, "allow_rdp", False)
    console = LocalConsole(allow_rdp=allow_rdp)
    if not console.available():
        if allow_rdp:
            raise RuntimeError("Откройте CMD или PowerShell в активном разблокированном сеансе Windows.")
        hint = f" Для работы через RDP используйте {options.command} --allow-rdp." if options.command in {"init", "serve"} else ""
        raise RuntimeError("Откройте CMD или PowerShell на разблокированной физической консоли Windows." + hint)
    if console.is_elevated():
        raise RuntimeError("Запустите эту команду в обычном CMD или PowerShell без прав администратора.")

    directory = (options.state_dir or server_dir()).expanduser().resolve()
    if options.command == "init":
        if (options.address is None) != (options.network is None):
            raise ValueError("Укажите --address и --network вместе или выберите интерфейс в меню init.")
        if directory.exists():
            raise FileExistsError(f"Папка состояния уже существует: {directory}")
        if options.address is None:
            options.address, options.network = choose_lan()
        if not console.available():
            raise RuntimeError("Сеанс больше недоступен. Повторите init после разблокировки.")
        initialize(options, directory)
        return
    config = directory / CONFIG_FILENAME
    if not config.is_file():
        if directory.exists():
            raise ValueError(f"В папке {directory} отсутствует {CONFIG_FILENAME}. Проверьте путь --state-dir или восстановите конфигурацию.")
        init = "init --allow-rdp" if allow_rdp else "init"
        raise ValueError(f"Папка настроек {directory} не найдена. Для первого запуска выполните {init}. "
                         "Для существующей конфигурации укажите её папку через --state-dir.")
    settings = ServerSettings.model_validate_json(config.read_bytes())
    public = PublicConnection.model_validate_json((directory / CONNECTION_FILENAME).read_bytes())
    if settings.endpoint != public.endpoint:
        raise ValueError("Адрес, порт или ID отличаются от публичного файла подключения.")
    if options.command == "rotate-token":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind((str(settings.endpoint.address), settings.endpoint.port))
            token = generate_token()
            save_json(directory / CONFIG_FILENAME, settings.model_copy(update={"token_sha256": token_digest(token)}))
            print_pairing(public, directory, token)
        return

    interface = actual_network(settings)
    check_server_certificate(directory, settings.endpoint, public.ca_pem)
    project_dir = options.project_dir
    if project_dir is not None:
        project_dir = project_dir.expanduser().resolve(strict=True)
        if not project_dir.is_dir() or project_dir == project_dir.parent or project_dir.drive.startswith("\\"):
            raise ValueError("Укажите отдельную папку проекта на локальном диске Windows.")
        print(f"Папка для записи файлов проекта: {project_dir}")
    print(f"Интерфейс: {interface}. Подсеть: {settings.network}.")
    print(f"MCP: {settings.endpoint.url}. Для остановки нажмите Ctrl+C.")
    if input("Введите START для запуска: ").strip() != "START" or not console.available():
        print("Запуск отменён.")
        return
    if not serve(directory, settings, console, project_dir=project_dir):
        raise RuntimeError("MCP-сервер не запустился. Проверьте сообщения выше.")


def pair(options) -> None:
    public = PublicConnection.model_validate_json(options.connection.read_bytes())
    fingerprint = options.fingerprint.replace(":", "").strip().lower()
    client_tls(public.ca_pem, fingerprint)
    if not sys.stdin.isatty():
        raise RuntimeError("Выполните pair в интерактивном терминале.")
    token = getpass.getpass("Токен Windows: ")
    if not TOKEN.fullmatch(token):
        raise ValueError("Ожидается токен из консоли Windows длиной 43 символа.")
    path = options.pairing.expanduser().absolute()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    save_json(path, Pairing(connection=public, ca_sha256=fingerprint, token=token))
    print(f"Сохранено подключение к {public.endpoint.url}. Проверьте его командой check.")


def duration(value: str) -> float:
    seconds = float(value)
    if not 0.1 <= seconds <= 30:
        raise argparse.ArgumentTypeError("Укажите число от 0.1 до 30 секунд.")
    return seconds


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="win-lan-mcp", description="Локальный MCP для Windows и Mac")
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("init", help="Windows: создать ключи, настройки и токен")
    setup.add_argument("--address", help="IPv4-адрес Windows")
    setup.add_argument("--network", help="Фактическая IPv4-подсеть в CIDR")
    setup.add_argument("--allow-rdp", action="store_true", help="Разрешить начальную настройку в своём активном RDP-сеансе")
    setup.add_argument("--port", type=int, default=DEFAULT_PORT)
    start = commands.add_parser("serve", help="Windows: запустить сервер в локальной консоли")
    start.add_argument(
        "--allow-rdp", action="store_true",
        help="Разрешить запуск сервера и подтверждение команд в текущем активном RDP-сеансе",
    )
    start.add_argument("--project-dir", type=Path, help="Папка проекта для создания и обновления текстовых файлов")
    rotate = commands.add_parser("rotate-token", help="Windows: заменить токен после остановки сервера")
    for command in (setup, start, rotate):
        command.add_argument("--state-dir", type=Path, help="Папка состояния Windows")

    discover_command = commands.add_parser("discover", help="Mac: показать объявления mDNS")
    pairing = commands.add_parser("pair", help="Mac: сохранить проверенный CA и токен")
    pairing.add_argument("--connection", type=Path, required=True, help="Публичный connection.json")
    pairing.add_argument("--fingerprint", required=True, help="SHA-256 CA из консоли Windows")
    verify = commands.add_parser("check", help="Mac: проверить TLS, токен и MCP")
    proxy = commands.add_parser("bridge", help="Mac: предоставить инструменты локальному MCP-агенту")
    for command in (pairing, verify, proxy):
        command.add_argument("--pairing", type=Path, default=pairing_path(), help="Файл пары Mac")
    for command in (discover_command, verify, proxy):
        command.add_argument("--seconds", type=duration, default=3.0, help="Время поиска mDNS")
        command.add_argument("--interface", type=ipaddress.IPv4Address, help="Локальный IPv4 Mac для mDNS")
    for command in (verify, proxy):
        command.add_argument("--direct", action="store_true", help="Использовать адрес из файла пары без mDNS")
    return parser


def error_text(error: Exception) -> str:
    if isinstance(error, ExceptionGroup):
        return error_text(error.exceptions[0])
    if isinstance(error, ValidationError):
        fields = [".".join(map(str, entry["loc"])) for entry in error.errors(include_input=False)]
        details = ", ".join(field for field in fields if field)
        return f"Неверная конфигурация. Поля: {details}." if details else "Неверная конфигурация."
    return str(error)


def main(argv: list[str] | None = None) -> int:
    options = build_parser().parse_args(argv)
    try:
        if options.command in {"init", "serve", "rotate-token"}:
            windows_command(options)
        elif options.command == "pair":
            pair(options)
        elif options.command == "discover":
            interface = str(options.interface) if options.interface else None
            results = asyncio.run(discover(options.seconds, interface))
            print(json.dumps([result.model_dump(mode="json") for result in results], indent=2))
        else:
            pairing = Pairing.model_validate_json(options.pairing.expanduser().read_bytes())
            action = check if options.command == "check" else bridge
            asyncio.run(action(
                pairing,
                direct=options.direct,
                seconds=options.seconds,
                interface=str(options.interface) if options.interface else None,
            ))
    except (KeyboardInterrupt, EOFError):
        return 130
    except Exception as error:
        print(f"Ошибка: {error_text(error)}", file=sys.stderr)
        return 1
    return 0
