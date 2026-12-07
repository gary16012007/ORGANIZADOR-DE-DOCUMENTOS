"""Pruebas unitarias para el organizador local de archivos."""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import organizador_pc  # noqa: E402


class TestLocalOrganizer(unittest.TestCase):
    """Verifica clasificación, exclusiones de seguridad, colisiones, ejecución y deshacer."""

    def test_classify_extension_categories(self) -> None:
        cases = {
            "reporte.xlsx": "Excel",
            "datos.CSV": "Excel",
            "contrato.pdf": "PDF",
            "carta.docx": "Word",
            "slides.pptx": "Presentaciones",
            "foto.JPG": "Imagenes",
            "icono.webp": "Imagenes",
            "clip.mp4": "Videos",
            "cancion.mp3": "Audio",
            "archivo.zip": "Comprimidos",
            "notas.txt": "Texto",
            "setup.exe": "Instaladores",
            "desconocido.xyz": "Otros",
            "SIN_EXT": "Otros",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(organizador_pc.classify_extension(Path(name)), expected)

    def test_scan_skips_protected_and_already_organized_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            downloads = root / "Downloads"
            docs = root / "Documents"
            downloads.mkdir()
            docs.mkdir()

            # Archivos válidos para mover
            (downloads / "factura.pdf").write_bytes(b"pdf")
            (downloads / "foto.png").write_bytes(b"png")

            # Archivos que deben ignorarse
            (downloads / "AccesoDirecto.lnk").write_bytes(b"lnk")
            (downloads / "desktop.ini").write_text("config", encoding="utf-8")
            (downloads / "descarga.crdownload").write_bytes(b"tmp")
            (downloads / ".oculto.txt").write_text("hidden", encoding="utf-8")

            # Proyecto de código dentro de Documents (no debe tocarse)
            project_dir = docs / "mi_app"
            project_dir.mkdir()
            (project_dir / "package.json").write_text("{}", encoding="utf-8")
            (project_dir / "logo.png").write_bytes(b"png")

            # Carpeta excluida (.venv)
            venv_dir = downloads / ".venv"
            venv_dir.mkdir()
            (venv_dir / "lib.txt").write_text("venv", encoding="utf-8")

            # Archivo ya organizado dentro de Documents/PDF
            organized_pdf = docs / "PDF"
            organized_pdf.mkdir()
            (organized_pdf / "ya_ordenado.pdf").write_bytes(b"pdf")

            moves = organizador_pc.scan_files_to_organize(
                source_folders=[downloads, docs],
                destination_root=docs,
                recursive=True,
                include_projects=False,
            )

            moved_names = sorted(m.source.name for m in moves)
            self.assertEqual(moved_names, ["factura.pdf", "foto.png"])

    def test_collision_resolution_within_batch_and_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_dir = root / "Documents" / "PDF"
            target_dir.mkdir(parents=True)
            (target_dir / "doc.pdf").write_bytes(b"existing")

            reserved: set[Path] = set()
            fixed_now = datetime(2026, 12, 6, 22, 30, 0)

            first = organizador_pc.resolve_unique_destination(
                target_dir=target_dir,
                filename="doc.pdf",
                reserved_paths=reserved,
                now=fixed_now,
            )
            second = organizador_pc.resolve_unique_destination(
                target_dir=target_dir,
                filename="doc.pdf",
                reserved_paths=reserved,
                now=fixed_now,
            )

            self.assertEqual(first.name, "doc_20261206_223000.pdf")
            self.assertEqual(second.name, "doc_20261206_223000_1.pdf")

    def test_execute_moves_and_undo_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            downloads = root / "Downloads"
            desktop = root / "Desktop"
            docs = root / "Documents"
            downloads.mkdir()
            desktop.mkdir()
            docs.mkdir()

            f1 = downloads / "reporte.xlsx"
            f2 = desktop / "reporte.xlsx"  # Mismo nombre en distinta carpeta origen
            f3 = downloads / "imagen.jpg"
            f1.write_text("excel1", encoding="utf-8")
            f2.write_text("excel2", encoding="utf-8")
            f3.write_bytes(b"jpgdata")

            moves = organizador_pc.scan_files_to_organize(
                source_folders=[downloads, desktop],
                destination_root=docs,
            )
            self.assertEqual(len(moves), 3)

            moved_count, errors, log_path = organizador_pc.execute_moves(moves, docs)
            self.assertEqual(moved_count, 3)
            self.assertEqual(errors, 0)
            self.assertIsNotNone(log_path)
            assert log_path is not None
            self.assertTrue(log_path.exists())

            # Origenes movidos, destinos creados sin sobrescribir duplicado
            self.assertFalse(f1.exists())
            self.assertFalse(f2.exists())
            self.assertFalse(f3.exists())
            excel_files = list((docs / "Excel").glob("reporte*.xlsx"))
            self.assertEqual(len(excel_files), 2)
            self.assertTrue((docs / "Imagenes" / "imagen.jpg").exists())

            # Deshacer restaura todo exactamente a su origen
            restored, undo_errors = organizador_pc.undo_from_log(log_path)
            self.assertEqual(restored, 3)
            self.assertEqual(undo_errors, 0)
            self.assertEqual(f1.read_text(encoding="utf-8"), "excel1")
            self.assertEqual(f2.read_text(encoding="utf-8"), "excel2")
            self.assertEqual(f3.read_bytes(), b"jpgdata")

    def test_resolve_azure_connection_string_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_file = Path(tmp) / "local.settings.json"
            settings_file.write_text(
                json.dumps({"Values": {"AzureWebJobsStorage": "ConnFromSettings"}}),
                encoding="utf-8",
            )
            self.assertEqual(
                organizador_pc.resolve_azure_connection_string("ExplicitConn", settings_file),
                "ExplicitConn",
            )
            with patch.dict("os.environ", {"AZURE_STORAGE_CONNECTION_STRING": "EnvConn"}, clear=True):
                self.assertEqual(
                    organizador_pc.resolve_azure_connection_string(None, settings_file),
                    "EnvConn",
                )
            with patch.dict("os.environ", {}, clear=True):
                self.assertEqual(
                    organizador_pc.resolve_azure_connection_string(None, settings_file),
                    "ConnFromSettings",
                )

    def test_collect_organized_files_ignores_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp) / "Documentos"
            (docs / "PDF").mkdir(parents=True)
            (docs / "Organizador_Logs").mkdir(parents=True)
            (docs / "PDF" / "a.pdf").write_bytes(b"pdf")
            (docs / "Organizador_Logs" / "movimientos_1.json").write_text("{}", encoding="utf-8")

            found = organizador_pc.collect_organized_files(docs)
            self.assertEqual([p.name for p in found], ["a.pdf"])

    def test_upload_files_to_azure_with_mock_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "contrato.pdf"
            sample.write_bytes(b"%PDF-1.4 test")

            mock_container_client = MagicMock()
            mock_blob_client = MagicMock()
            mock_container_client.get_blob_client.return_value = mock_blob_client

            mock_service = MagicMock()
            mock_service.get_container_client.return_value = mock_container_client

            fake_blob_mod = types.ModuleType("azure.storage.blob")
            fake_blob_mod.BlobServiceClient = MagicMock()
            fake_blob_mod.BlobServiceClient.from_connection_string.return_value = mock_service
            fake_blob_mod.ContentSettings = lambda content_type=None: {"content_type": content_type}

            fake_exc_mod = types.ModuleType("azure.core.exceptions")
            fake_exc_mod.AzureError = Exception
            fake_exc_mod.ResourceExistsError = Exception

            fake_azure = types.ModuleType("azure")
            fake_storage = types.ModuleType("azure.storage")
            fake_core = types.ModuleType("azure.core")

            with patch.dict(
                sys.modules,
                {
                    "azure": fake_azure,
                    "azure.storage": fake_storage,
                    "azure.storage.blob": fake_blob_mod,
                    "azure.core": fake_core,
                    "azure.core.exceptions": fake_exc_mod,
                },
            ):
                uploaded, errors = organizador_pc.upload_files_to_azure(
                    [sample],
                    connection_string="UseDevelopmentStorage=true",
                    container_name="entrada-desordenada",
                )

            self.assertEqual(uploaded, 1)
            self.assertEqual(errors, 0)
            mock_container_client.get_blob_client.assert_called_once_with("contrato.pdf")
            mock_blob_client.upload_blob.assert_called_once()


if __name__ == "__main__":
    unittest.main()
