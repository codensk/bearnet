# Ведомость компонентов BearNet

`scripts/security/sbom.sh` создаёт JSON-отчёты CycloneDX для Rust-пакетов и production-зависимостей веб-панели. Для клиента используется граф с возможностью `ffi`. Отчёт клиента охватывает зависимости Rust, вошедшие в статическую библиотеку macOS. Подписи, системные фреймворки и содержимое DMG проверяются отдельно. [Проверки кандидата в бету](../docs/security/release-checklist.md)

Для формирования отчётов нужны `cargo-cyclonedx`, npm и Python 3. Храните отчёты вместе с SHA-256 артефактов и хешем коммита сборки.

```bash
mkdir -p sbom-output
scripts/security/sbom.sh sbom-output
```
