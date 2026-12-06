# Протокол BearNet

- [Формат BearNet v1](bearnet-v1.md) описывает сообщения, сессии, ротацию и телеметрию.
- [Транспорт HTTPS](https-transport.md) описывает передачу кадров через WebSocket.

В рабочей копии `scripts/test-fuzz.sh` запускает семь локальных целей libFuzzer на синтетических входах. Для запуска нужны Rust nightly, cargo-fuzz и Python 3.
