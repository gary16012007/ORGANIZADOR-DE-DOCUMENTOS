"""Organizador local de archivos para Windows/PC (sin nube).

Busca archivos en las carpetas personales del usuario (Descargas, Escritorio,
Documentos, Imágenes, Videos y Música) o en rutas personalizadas, los clasifica
por extensión y los mueve de forma segura a subcarpetas organizadas dentro de
``Documentos`` (``Excel/``, ``PDF/``, ``Word/``, ``Imagenes/``, etc.).

Incluye protecciones para no tocar archivos del sistema, programas, carpetas ocultas
ni proyectos de programación, vista previa antes de mover, resolución de colisiones
sin sobrescritura y registro JSON para deshacer movimientos (``--deshacer-ultimo``).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import mimetypes
import os
import shutil
import sys
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Iterable

# ---------------------------------------------------------------------------
# Constantes de clasificación y seguridad
# ---------------------------------------------------------------------------

EXTENSION_CATEGORY_MAP: Final[dict[str, str]] = {
    # Hojas de cálculo y datos tabulares
    ".xlsx": "Excel",
    ".xls": "Excel",
    ".xlsm": "Excel",
    ".xlsb": "Excel",
    ".csv": "Excel",
    ".ods": "Excel",
    # PDF
    ".pdf": "PDF",
    # Documentos de texto
    ".docx": "Word",
    ".doc": "Word",
    ".odt": "Word",
    ".rtf": "Word",
    # Presentaciones
    ".pptx": "Presentaciones",
    ".ppt": "Presentaciones",
    ".ppsx": "Presentaciones",
    ".odp": "Presentaciones",
    # Imágenes
    ".jpg": "Imagenes",
    ".jpeg": "Imagenes",
    ".png": "Imagenes",
    ".gif": "Imagenes",
    ".bmp": "Imagenes",
    ".webp": "Imagenes",
    ".svg": "Imagenes",
    ".heic": "Imagenes",
    ".tiff": "Imagenes",
    ".tif": "Imagenes",
    ".ico": "Imagenes",
    # Videos
    ".mp4": "Videos",
    ".mkv": "Videos",
    ".avi": "Videos",
    ".mov": "Videos",
    ".wmv": "Videos",
    ".webm": "Videos",
    ".m4v": "Videos",
    # Audio
    ".mp3": "Audio",
    ".wav": "Audio",
    ".flac": "Audio",
    ".aac": "Audio",
    ".ogg": "Audio",
    ".m4a": "Audio",
    ".wma": "Audio",
    # Comprimidos
    ".zip": "Comprimidos",
    ".rar": "Comprimidos",
    ".7z": "Comprimidos",
    ".tar": "Comprimidos",
    ".gz": "Comprimidos",
    ".bz2": "Comprimidos",
    ".xz": "Comprimidos",
    # Texto plano y notas
    ".txt": "Texto",
    ".md": "Texto",
    ".log": "Texto",
    # Instaladores
    ".exe": "Instaladores",
    ".msi": "Instaladores",
    ".msix": "Instaladores",
}
DEFAULT_CATEGORY: Final[str] = "Otros"
LOGS_FOLDER_NAME: Final[str] = "Organizador_Logs"
DEFAULT_AZURE_INPUT_CONTAINER: Final[str] = "entrada-desordenada"
AZURITE_CONNECTION_STRING: Final[str] = "UseDevelopmentStorage=true"

CATEGORY_FOLDERS: Final[frozenset[str]] = frozenset(
    set(EXTENSION_CATEGORY_MAP.values()) | {DEFAULT_CATEGORY, LOGS_FOLDER_NAME}
)

# Extensiones que jamás deben moverse (accesos directos, descargas activas, binarios de sistema).
IGNORED_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".lnk",
        ".url",
        ".ini",
        ".tmp",
        ".temp",
        ".crdownload",
        ".part",
        ".opdownload",
        ".download",
        ".sys",
        ".dll",
        ".drv",
        ".ocx",
        ".cpl",
        ".dat",
        ".reg",
    }
)

# Directorios que nunca se deben escanear para proteger Windows, apps y proyectos.
EXCLUDED_DIR_NAMES: Final[frozenset[str]] = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "appdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "msocache",
        "perflogs",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".git",
        ".hg",
        ".svn",
        ".vscode",
        ".idea",
        ".gemini",
        ".azure",
        "__pycache__",
        "__blobstorage__",
        "__queuestorage__",
        "dist",
        "build",
        "target",
        "my games",
        "visual studio 2022",
        "iisexpress",
        LOGS_FOLDER_NAME.lower(),
    }
)

# Archivos marcadores de proyectos de software/repositorios.
PROJECT_MARKERS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "cargo.toml",
        "pom.xml",
        "go.mod",
        "composer.json",
    }
)

# GUIDs oficiales de Windows Known Folders.
KNOWN_FOLDER_GUIDS: Final[dict[str, str]] = {
    "Documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "Downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
    "Desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "Pictures": "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
    "Videos": "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}",
    "Music": "{4BD8D571-6D19-48D3-BE97-422220080E43}",
}

FILE_ATTRIBUTE_HIDDEN: Final[int] = 0x2
FILE_ATTRIBUTE_SYSTEM: Final[int] = 0x4


@dataclass(frozen=True)
class PlannedMove:
    """Representa un movimiento planificado de un archivo."""

    source: Path
    category: str
    destination: Path


# ---------------------------------------------------------------------------
# Detección de carpetas del sistema y atributos ocultos
# ---------------------------------------------------------------------------


def get_windows_known_folder(folder_key: str) -> Path | None:
    """Obtiene la ruta real de una carpeta de usuario en Windows (incluye OneDrive)."""
    if os.name != "nt":
        return None
    guid_str = KNOWN_FOLDER_GUIDS.get(folder_key)
    if not guid_str:
        return None

    try:
        from ctypes import wintypes

        sh_get_known = ctypes.windll.shell32.SHGetKnownFolderPath
        sh_get_known.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_wchar_p),
        ]
        ptr = ctypes.c_wchar_p()
        guid_bytes = uuid.UUID(guid_str).bytes_le
        buf = ctypes.create_string_buffer(guid_bytes)
        rc = sh_get_known(buf, 0, None, ctypes.byref(ptr))
        try:
            if rc == 0 and ptr.value:
                return Path(ptr.value)
        finally:
            if ptr:
                ctypes.windll.ole32.CoTaskMemFree(ptr)
    except Exception:
        return None
    return None


def get_default_destination_folder() -> Path:
    """Devuelve la carpeta Documentos del usuario (compatible con Windows/OneDrive)."""
    docs = get_windows_known_folder("Documents")
    if docs and docs.exists():
        return docs
    return Path.home() / "Documents"


def get_default_source_folders() -> list[Path]:
    """Devuelve las carpetas personales estándar existentes en el equipo."""
    fallback_names = ("Downloads", "Desktop", "Documents", "Pictures", "Videos", "Music")
    seen: set[Path] = set()
    folders: list[Path] = []

    for key in fallback_names:
        candidate = get_windows_known_folder(key) or (Path.home() / key)
        if candidate.exists() and candidate.is_dir():
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                folders.append(candidate)

    return folders


def is_hidden_or_system(path: Path) -> bool:
    """Indica si un archivo o carpeta es oculto o de sistema."""
    if path.name.startswith(".") or path.name.startswith("$"):
        return True
    if os.name == "nt":
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            if attrs != -1 and (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)):
                return True
        except Exception:
            pass
    return False


# ---------------------------------------------------------------------------
# Lógica de clasificación, filtrado y resolución de colisiones
# ---------------------------------------------------------------------------


def classify_extension(file_path: Path) -> str:
    """Devuelve la carpeta categoría correspondiente a la extensión del archivo."""
    return EXTENSION_CATEGORY_MAP.get(file_path.suffix.lower(), DEFAULT_CATEGORY)


def is_project_directory(dir_path: Path) -> bool:
    """Detecta si un directorio es raíz de un repositorio o proyecto de código."""
    try:
        for entry in dir_path.iterdir():
            if entry.name.lower() in PROJECT_MARKERS:
                return True
    except OSError:
        return True
    return False


def should_skip_directory(
    dir_path: Path,
    destination_root: Path,
    include_projects: bool = False,
) -> bool:
    """Determina si una carpeta debe omitirse durante el escaneo."""
    name_lower = dir_path.name.lower()
    if name_lower in EXCLUDED_DIR_NAMES:
        return True
    if is_hidden_or_system(dir_path):
        return True

    # Evitar re-escanear las carpetas ya organizadas dentro del destino.
    try:
        resolved_dir = dir_path.resolve()
        resolved_dest = destination_root.resolve()
        if resolved_dir.parent == resolved_dest and dir_path.name in CATEGORY_FOLDERS:
            return True
    except OSError:
        return True

    if not include_projects and is_project_directory(dir_path):
        return True

    return False


def should_skip_file(file_path: Path) -> bool:
    """Determina si un archivo debe omitirse (ocultos, temporales, accesos directos)."""
    if is_hidden_or_system(file_path):
        return True
    if file_path.suffix.lower() in IGNORED_EXTENSIONS:
        return True
    return False


def resolve_unique_destination(
    target_dir: Path,
    filename: str,
    reserved_paths: set[Path],
    now: datetime | None = None,
) -> Path:
    """Calcula una ruta destino libre de colisiones en disco y dentro del lote actual."""
    candidate = target_dir / filename
    if not candidate.exists() and candidate not in reserved_paths:
        reserved_paths.add(candidate)
        return candidate

    timestamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    stem = Path(filename).stem
    suffix = Path(filename).suffix

    candidate = target_dir / f"{stem}_{timestamp}{suffix}"
    counter = 1
    while candidate.exists() or candidate in reserved_paths:
        candidate = target_dir / f"{stem}_{timestamp}_{counter}{suffix}"
        counter += 1

    reserved_paths.add(candidate)
    return candidate


def scan_files_to_organize(
    source_folders: Iterable[Path],
    destination_root: Path,
    recursive: bool = True,
    include_projects: bool = False,
) -> list[PlannedMove]:
    """Escanea las carpetas origen y construye el plan de movimientos sin modificar archivos."""
    planned_moves: list[PlannedMove] = []
    reserved_destinations: set[Path] = set()
    visited_files: set[Path] = set()
    resolved_dest_root = destination_root.resolve()

    def _scan_dir(current_dir: Path, is_root_source: bool = False) -> None:
        if not is_root_source and should_skip_directory(
            current_dir,
            destination_root=resolved_dest_root,
            include_projects=include_projects,
        ):
            return

        try:
            entries = sorted(current_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError as exc:
            print(f"[AVISO] No se pudo leer '{current_dir}': {exc}", file=sys.stderr)
            return

        for entry in entries:
            if entry.is_symlink():
                continue

            if entry.is_dir():
                if recursive:
                    _scan_dir(entry, is_root_source=False)
                continue

            if not entry.is_file() or should_skip_file(entry):
                continue

            try:
                resolved_file = entry.resolve()
            except OSError:
                continue

            if resolved_file in visited_files:
                continue
            visited_files.add(resolved_file)

            category = classify_extension(entry)
            target_dir = destination_root / category

            # Si el archivo ya está directamente en la carpeta categoría correcta, omitir.
            if entry.parent.resolve() == target_dir.resolve():
                continue

            destination = resolve_unique_destination(
                target_dir=target_dir,
                filename=entry.name,
                reserved_paths=reserved_destinations,
            )
            planned_moves.append(
                PlannedMove(source=entry, category=category, destination=destination)
            )

    for folder in source_folders:
        if folder.exists() and folder.is_dir():
            _scan_dir(folder, is_root_source=True)
        else:
            print(f"[AVISO] Carpeta origen no encontrada: '{folder}'", file=sys.stderr)

    return planned_moves


# ---------------------------------------------------------------------------
# Ejecución, vista previa y deshacer
# ---------------------------------------------------------------------------


def print_plan_summary(
    moves: list[PlannedMove],
    destination_root: Path,
    show_all: bool = False,
) -> None:
    """Imprime un resumen claro de los movimientos planificados por categoría."""
    if not moves:
        print("\n[OK] No se encontraron archivos pendientes por organizar.")
        return

    by_category: dict[str, list[PlannedMove]] = defaultdict(list)
    for move in moves:
        by_category[move.category].append(move)

    print(f"\nSe encontraron {len(moves)} archivo(s) para organizar en '{destination_root}':\n")
    for category in sorted(by_category):
        items = by_category[category]
        print(f"  [{category}/] ({len(items)} archivo(s))")
        preview_items = items if show_all else items[:5]
        for item in preview_items:
            renamed_note = (
                f" -> {item.destination.name}" if item.destination.name != item.source.name else ""
            )
            print(f"    - {item.source}{renamed_note}")
        if not show_all and len(items) > 5:
            print(f"    ... y {len(items) - 5} archivo(s) más (usa --detalle para ver todos)")


def execute_moves(
    moves: list[PlannedMove],
    destination_root: Path,
) -> tuple[int, int, Path | None]:
    """Ejecuta los movimientos planificados y guarda un log JSON para poder deshacer."""
    moved_records: list[dict[str, str]] = []
    errors = 0

    for move in moves:
        try:
            move.destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(move.source), str(move.destination))
            moved_records.append(
                {
                    "source": str(move.source),
                    "destination": str(move.destination),
                    "category": move.category,
                }
            )
        except OSError as exc:
            errors += 1
            print(f"[ERROR] No se pudo mover '{move.source}': {exc}", file=sys.stderr)

    log_path: Path | None = None
    if moved_records:
        logs_dir = destination_root / LOGS_FOLDER_NAME
        logs_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_path = logs_dir / f"movimientos_{stamp}.json"
        payload = {
            "created_at": datetime.now().isoformat(),
            "destination_root": str(destination_root),
            "moved_count": len(moved_records),
            "moves": moved_records,
        }
        log_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    return len(moved_records), errors, log_path


def find_latest_log(destination_root: Path) -> Path | None:
    """Busca el archivo de log de movimientos más reciente."""
    logs_dir = destination_root / LOGS_FOLDER_NAME
    if not logs_dir.exists():
        return None
    logs = sorted(logs_dir.glob("movimientos_*.json"))
    return logs[-1] if logs else None


def undo_from_log(log_path: Path) -> tuple[int, int]:
    """Revierte los movimientos registrados en un archivo log JSON."""
    data = json.loads(log_path.read_text(encoding="utf-8"))
    moves = data.get("moves", [])
    restored = 0
    errors = 0

    for item in reversed(moves):
        src = Path(item["source"])
        dest = Path(item["destination"])
        if not dest.exists():
            print(f"[AVISO] No existe en destino (omitido): '{dest}'", file=sys.stderr)
            continue
        if src.exists():
            print(f"[AVISO] Ya existe un archivo en origen (no sobrescrito): '{src}'", file=sys.stderr)
            errors += 1
            continue
        try:
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(dest), str(src))
            restored += 1
        except OSError as exc:
            errors += 1
            print(f"[ERROR] No se pudo restaurar '{dest}': {exc}", file=sys.stderr)

    return restored, errors


# ---------------------------------------------------------------------------
# Respaldo opcional en Azure Blob Storage
# ---------------------------------------------------------------------------


def resolve_azure_connection_string(
    cli_value: str | None = None,
    sibling_settings_path: Path | None = None,
) -> str:
    """Resuelve la cadena de conexión desde CLI, entorno, proyecto Azure hermano o Azurite."""
    if cli_value:
        return cli_value

    env_conn = os.getenv("AZURE_STORAGE_CONNECTION_STRING") or os.getenv("AzureWebJobsStorage")
    if env_conn:
        return env_conn

    settings_file = sibling_settings_path or (
        Path(__file__).resolve().parent.parent / "azure-blob-organizer" / "local.settings.json"
    )
    if settings_file.exists():
        try:
            data = json.loads(settings_file.read_text(encoding="utf-8"))
            conn = data.get("Values", {}).get("AzureWebJobsStorage")
            if conn:
                return str(conn)
        except (OSError, json.JSONDecodeError):
            pass

    return AZURITE_CONNECTION_STRING


def collect_organized_files(destination_root: Path) -> list[Path]:
    """Recopila los archivos ya organizados dentro de las carpetas categoría del destino."""
    files: list[Path] = []
    for folder_name in sorted(CATEGORY_FOLDERS - {LOGS_FOLDER_NAME}):
        category_dir = destination_root / folder_name
        if not category_dir.exists() or not category_dir.is_dir():
            continue
        for entry in sorted(category_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_file() and not should_skip_file(entry):
                files.append(entry)
    return files


def upload_files_to_azure(
    file_paths: Iterable[Path],
    connection_string: str,
    container_name: str = DEFAULT_AZURE_INPUT_CONTAINER,
) -> tuple[int, int]:
    """Sube archivos locales al contenedor de entrada en Azure/Azurite para su organización."""
    try:
        from azure.core.exceptions import AzureError, ResourceExistsError
        from azure.storage.blob import BlobServiceClient, ContentSettings
    except ImportError as exc:
        raise RuntimeError(
            "Para usar --subir-azure necesitas 'azure-storage-blob'. "
            "Instálalo con 'pip install -r requirements.txt' o ejecuta este script usando "
            "el Python del entorno virtual de azure-blob-organizer."
        ) from exc

    paths = [p for p in file_paths if p.exists() and p.is_file()]
    if not paths:
        print("\n[AZURE] No hay archivos para subir.")
        return 0, 0

    target_label = "Azurite (local)" if connection_string == AZURITE_CONNECTION_STRING else "Azure Storage"
    print(f"\n[AZURE] Conectando a {target_label} -> contenedor '{container_name}'...")

    blob_service = BlobServiceClient.from_connection_string(connection_string)
    try:
        blob_service.create_container(container_name)
    except ResourceExistsError:
        pass

    container_client = blob_service.get_container_client(container_name)
    uploaded = 0
    errors = 0

    total = len(paths)
    for idx, file_path in enumerate(paths, start=1):
        content_type, _ = mimetypes.guess_type(str(file_path))
        settings = ContentSettings(content_type=content_type or "application/octet-stream")
        try:
            with file_path.open("rb") as stream:
                container_client.get_blob_client(file_path.name).upload_blob(
                    stream,
                    overwrite=True,
                    content_settings=settings,
                )
            uploaded += 1
            print(f"  [{idx}/{total}] Subido: {file_path.name}")
        except (OSError, AzureError) as exc:
            errors += 1
            print(f"  [ERROR] No se pudo subir '{file_path.name}': {exc}", file=sys.stderr)

    return uploaded, errors


# ---------------------------------------------------------------------------
# Interfaz de línea de comandos
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Busca archivos en tu PC y los organiza por tipo dentro de Documentos.",
    )
    parser.add_argument(
        "--origen",
        nargs="+",
        type=Path,
        help=(
            "Carpeta(s) donde buscar archivos. Por defecto: Descargas, Escritorio, "
            "Documentos, Imágenes, Videos y Música."
        ),
    )
    parser.add_argument(
        "--destino",
        type=Path,
        help="Carpeta destino donde crear las subcarpetas ordenadas (por defecto: Documentos).",
    )
    parser.add_argument(
        "--dry-run",
        "--vista-previa",
        dest="dry_run",
        action="store_true",
        help="Muestra qué archivos se moverían sin hacer cambios reales.",
    )
    parser.add_argument(
        "--si",
        "--yes",
        dest="auto_confirm",
        action="store_true",
        help="Ejecuta los movimientos sin pedir confirmación interactiva.",
    )
    parser.add_argument(
        "--sin-subcarpetas",
        action="store_true",
        help="Solo busca en el nivel principal de cada carpeta origen (no recursivo).",
    )
    parser.add_argument(
        "--incluir-proyectos",
        action="store_true",
        help="Permite entrar en carpetas que parecen proyectos de programación.",
    )
    parser.add_argument(
        "--detalle",
        action="store_true",
        help="Muestra la lista completa de todos los archivos encontrados en la vista previa.",
    )
    parser.add_argument(
        "--deshacer-ultimo",
        action="store_true",
        help="Revierte la última organización realizada usando el log más reciente.",
    )
    parser.add_argument(
        "--deshacer",
        type=Path,
        help="Revierte los movimientos indicados en un archivo JSON de log específico.",
    )
    parser.add_argument(
        "--subir-azure",
        action="store_true",
        help="Después de organizar en tu PC, sube una copia de respaldo al contenedor de Azure/Azurite.",
    )
    parser.add_argument(
        "--solo-subir-azure",
        action="store_true",
        help="Sube a Azure/Azurite los archivos ya organizados en Documentos sin mover archivos locales.",
    )
    parser.add_argument(
        "--connection-string",
        help="Cadena de conexión de Azure Storage (por defecto usa env/azure-blob-organizer/Azurite).",
    )
    parser.add_argument(
        "--azure-container",
        default=DEFAULT_AZURE_INPUT_CONTAINER,
        help=f"Contenedor de entrada en Azure (default: {DEFAULT_AZURE_INPUT_CONTAINER}).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    destination_root = (args.destino or get_default_destination_folder()).expanduser()

    if args.deshacer or args.deshacer_ultimo:
        log_path = args.deshacer or find_latest_log(destination_root)
        if not log_path or not log_path.exists():
            print(
                f"[ERROR] No se encontró ningún log de movimientos en '{destination_root / LOGS_FOLDER_NAME}'.",
                file=sys.stderr,
            )
            return 1
        restored, errors = undo_from_log(log_path)
        print(f"\n[OK] Restaurados: {restored} archivo(s) | Errores: {errors}.")
        return 0 if errors == 0 else 1

    if args.solo_subir_azure:
        existing_files = collect_organized_files(destination_root)
        print(f"Archivos ya organizados encontrados en '{destination_root}': {len(existing_files)}")
        if not existing_files:
            return 0
        if args.dry_run:
            print("[VISTA PREVIA] No se subió ningún archivo a Azure.")
            return 0
        if not args.auto_confirm:
            answer = input(
                f"¿Confirmas subir {len(existing_files)} archivo(s) a '{args.azure_container}' en Azure/Azurite? [s/N]: "
            ).strip().lower()
            if answer not in {"s", "si", "sí", "y", "yes"}:
                print("Subida cancelada.")
                return 0
        conn_str = resolve_azure_connection_string(args.connection_string)
        try:
            uploaded, upload_errors = upload_files_to_azure(
                existing_files,
                connection_string=conn_str,
                container_name=args.azure_container,
            )
        except RuntimeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1
        print(f"\n[AZURE] Subidos: {uploaded} archivo(s) | Errores: {upload_errors}.")
        return 0 if upload_errors == 0 else 1

    source_folders = (
        [p.expanduser() for p in args.origen]
        if args.origen
        else get_default_source_folders()
    )

    print("Carpetas origen a escanear:")
    for folder in source_folders:
        print(f"  - {folder}")
    print(f"Carpeta destino (organizada): {destination_root}")

    moves = scan_files_to_organize(
        source_folders=source_folders,
        destination_root=destination_root,
        recursive=not args.sin_subcarpetas,
        include_projects=args.incluir_proyectos,
    )
    print_plan_summary(moves, destination_root=destination_root, show_all=args.detalle)

    if not moves:
        return 0

    if args.dry_run:
        print("\n[VISTA PREVIA] No se movió ningún archivo.")
        return 0

    if not args.auto_confirm:
        answer = input(
            f"\n¿Confirmas mover {len(moves)} archivo(s) a '{destination_root}'? [s/N]: "
        ).strip().lower()
        if answer not in {"s", "si", "sí", "y", "yes"}:
            print("Operación cancelada. No se modificó ningún archivo.")
            return 0

    moved_count, errors, log_path = execute_moves(moves, destination_root=destination_root)
    print(f"\n[OK] Movidos: {moved_count} archivo(s) | Errores: {errors}.")
    if log_path:
        print(f"Registro guardado para deshacer si lo necesitas: {log_path}")
        print("Para revertir esta operación ejecuta: python organizador_pc.py --deshacer-ultimo")

    upload_errors = 0
    if args.subir_azure and moved_count > 0:
        conn_str = resolve_azure_connection_string(args.connection_string)
        moved_destinations = [m.destination for m in moves if m.destination.exists()]
        try:
            uploaded, upload_errors = upload_files_to_azure(
                moved_destinations,
                connection_string=conn_str,
                container_name=args.azure_container,
            )
            print(f"[AZURE] Respaldo subido: {uploaded} archivo(s) | Errores: {upload_errors}.")
        except RuntimeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    return 0 if (errors == 0 and upload_errors == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
