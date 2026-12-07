# BearNet

BearNet — VPN для подключения macOS-клиента к собственному Linux-серверу. Панель сервера выпускает файлы `.bearnet`, управляет пользователями и показывает расход общей квоты по их профилям. Клиент поддерживает UDP и HTTPS. В режиме Auto он может переключаться между ними, если оба транспорта настроены в профиле.

BearNet готовится к бете без независимого аудита. Публичные установочные артефакты пока недоступны. Для Linux-сервера требуется публичный IPv4. Для macOS-клиента требуется macOS 14 или новее. Apple Silicon проверен на сборке для разработки. Проверка Intel отложена.

- [Установка сервера на свой VPS](docs/install/linux.md)
- [Вход в веб-панель и выпуск профиля](docs/install/first-admin.md)
- [Работа с профилями в macOS](docs/install/macos.md)
- [Управление сервером](docs/guide/admin.md)
- [Диагностика](docs/operations/troubleshooting.md)
- [Подпись и сборка клиента](docs/development/macos-signing.md)
- [Ограничения беты](docs/security/limitations.md)
- [Протокол](docs/protocol/README.md)
- [Проверка производительности](docs/testing/performance.md)
