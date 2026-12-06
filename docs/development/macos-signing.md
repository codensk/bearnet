# BearNet для macOS

Требуются macOS 14 или новее, Xcode со Swift 6, XcodeGen 2.49.0 или новее и Rust с целями `aarch64-apple-darwin` и `x86_64-apple-darwin`. Скрипт генерации проекта собирает Rust-библиотеку `Artifacts/BearNetCore.xcframework` для обеих архитектур.

## Локальный просмотр

Из корня репозитория выполните `./script/build_and_run.sh --verify`. Команда соберёт конфигурацию `Preview` и откроет приложение. Для автоматических проверок используйте команды ниже.

```bash
cd apps/macos
Scripts/test-development-activation.sh --lint
Scripts/generate-project.sh
xcodebuild -project BearNet.xcodeproj -scheme BearNet -configuration Preview \
  -destination "platform=macOS,arch=$(uname -m)" -derivedDataPath .build/DerivedData test
```

Приложение в конфигурации `Preview` показывает экран настройки, инструкцию по согласованию расширений с macOS и состояние «VPN отключён». Системные расширения вызываются только из подписанной сборки в папке `/Applications`.

## Клиентское ядро и профили

В разделе «Профили» можно импортировать `.bearnet`, переименовывать, дублировать и удалять импортированные записи. Подписанное приложение хранит содержимое профилей в локальной Связке ключей пользователя. Список читает только атрибуты записей. Проверка работы со Связкой ключей выполняется тестом `KeychainProfileStoreTests` в подписанной конфигурации `Debug`.

При подключении приложение передаёт профиль отдельным сообщением `NETunnelProviderSession.sendProviderMessage`. Из параметров запуска, которые macOS показывает в системной диагностике, провайдер получает одноразовый идентификатор запроса выбранный транспорт и параметры пакетного фильтра. В настройках VPN сохраняются ID профиля и адрес сервера. После полного перезапуска провайдера требуется начать соединение из BearNet, чтобы приложение снова прочитало профиль из Связки ключей пользователя. [Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)

## Development signing и активация

Приложению и обоим расширениям нужны один Team ID, действующий сертификат **Apple Development** с закрытым ключом в локальной Связке ключей и macOS provisioning profiles для этой машины. Для профилей настройте разрешения, соответствующие каждому пакету.

| Пакет | Bundle ID | Разрешение |
| --- | --- | --- |
| Хост | `com.codensk.bearnet` | `com.apple.developer.system-extension.install`, `packet-tunnel-provider` и `content-filter-provider` |
| Туннель | `com.codensk.bearnet.tunnel` | `packet-tunnel-provider` в `com.apple.developer.networking.networkextension` |
| Фильтр | `com.codensk.bearnet.guard` | `content-filter-provider` в `com.apple.developer.networking.networkextension` |

В обоих расширениях имя `NEMachServiceName` имеет префикс группы приложений, указанной в подписи. Группа формируется из Team ID и Bundle ID приложения.

Передайте скрипту Team ID и имена или UUID установленных профилей.

```bash
cd apps/macos
export BEARNET_DEVELOPMENT_TEAM='<Team ID>'
export BEARNET_APP_PROFILE='<Профиль приложения>'
export BEARNET_TUNNEL_PROFILE='<Профиль туннеля>'
export BEARNET_GUARD_PROFILE='<Профиль фильтра>'
Scripts/test-development-activation.sh
```

Для проверки на временной команде можно задать отдельный `BEARNET_BUNDLE_IDENTIFIER` при вызове `Scripts/generate-project.sh` или `Scripts/test-development-activation.sh`. Идентификаторы расширений образуются из него с суффиксами `.tunnel` и `.guard`. Профили должны соответствовать этим трём идентификаторам.

Для профилей с именем `Mac Team Provisioning Profile`, которыми управляет Xcode, используйте автоматическую подпись. Эта команда использует уже установленные профили выбранной команды.

```bash
Scripts/generate-project.sh
xcodebuild -project BearNet.xcodeproj -scheme BearNet -configuration Debug \
  -destination 'generic/platform=macOS' -derivedDataPath .build/DerivedData \
  "DEVELOPMENT_TEAM=$BEARNET_DEVELOPMENT_TEAM" CODE_SIGN_STYLE=Automatic build
Scripts/package.sh .build/DerivedData/Build/Products/Debug/BearNet.app
```

Скрипт выведет путь к проверенной development-сборке. Поместите `BearNet.app` в `/Applications` и откройте. BearNet проверит оба расширения и запросит активацию, если это требуется. В macOS 15 и новее используйте «Системные настройки» → «Основные» → «Объекты входа и расширения» → «Сетевые расширения». В macOS 14 подтверждение находится в разделе «Конфиденциальность и безопасность».

После согласования выполните `Scripts/test-development-activation.sh --verify-installed`. Скрипт сверяет версии установленных расширений с версиями внутри приложения. Для приёмки повторите проверку после повторного входа в сеанс и перезагрузки.

## Подключение к своему серверу

Выпустите `.bearnet` в панели вашего сервера. Откройте «Профили» → «Импортировать…», выберите файл и нажмите «Подключить». В режиме «Из профиля» BearNet использует настройки файла. «Авто» начинает с UDP, переключается на HTTPS при потере связи и возвращается к UDP после новой аутентификации. Сервер без домена выдаёт профиль с SHA-256 отпечатком сертификата. Для доменного сервера без отпечатка используется стандартное доверие macOS.

Системная маршрутизация направляет IPv4, IPv6 и DNS в туннель. BearNet использует DNS Cloudflare по адресам `1.1.1.1` и `1.0.0.1`, если профиль содержит IPv4. Во время восстановления соединения macOS блокирует обычный прямой трафик. Отдельное расширение пакетного фильтра сохраняет блокировку после внешней остановки туннеля. Полная проверка сценариев падения процесса, сна, смены сети и перезагрузки зафиксирована в критериях приёмки плана 5. [Документация Apple о маршрутизации VPN](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)

## Прямая установка вне App Store

`Scripts/package.sh /путь/к/BearNet.app` проверяет подпись и обе архитектуры, затем создаёт образ DMG в `.build/dist`. DMG с Apple Development предназначен для Mac, зарегистрированных в профилях сборки.

Конфигурация `Release` использует подпись **Developer ID Application**, hardened runtime и отдельные entitlement-файлы. Для Developer ID профили сетевых расширений должны разрешать `packet-tunnel-provider-systemextension` и `content-filter-provider-systemextension` соответственно. Apple требует нотаризацию приложения и расширений для прямой установки при обычных настройках безопасности macOS. Нотаризованную сборку можно устанавливать на свой Mac и хранить локально. [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) · [Network Extensions Entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension) · [System Extensions](https://developer.apple.com/documentation/systemextensions)

Для `Release` задайте переменные профилей выше с именами или UUID профилей Developer ID. `BEARNET_DEVELOPER_ID_IDENTITY` содержит имя сертификата, а `BEARNET_NOTARY_PROFILE` — имя профиля учётных данных `notarytool` в Связке ключей. Выполните из `apps/macos`.

```bash
Scripts/generate-project.sh
xcodebuild -project BearNet.xcodeproj -scheme BearNet -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath .build/DerivedData \
  "DEVELOPMENT_TEAM=$BEARNET_DEVELOPMENT_TEAM" \
  "BEARNET_APP_PROFILE=$BEARNET_APP_PROFILE" \
  "BEARNET_TUNNEL_PROFILE=$BEARNET_TUNNEL_PROFILE" \
  "BEARNET_GUARD_PROFILE=$BEARNET_GUARD_PROFILE" \
  "CODE_SIGN_IDENTITY=$BEARNET_DEVELOPER_ID_IDENTITY" build
Scripts/package.sh .build/DerivedData/Build/Products/Release/BearNet.app

# Подставьте путь, который напечатал Scripts/package.sh.
bearnet_dmg='<путь к DMG Release>'
codesign --sign "$BEARNET_DEVELOPER_ID_IDENTITY" --timestamp "$bearnet_dmg"
xcrun notarytool submit "$bearnet_dmg" --keychain-profile "$BEARNET_NOTARY_PROFILE" --wait
xcrun stapler staple "$bearnet_dmg"
xcrun stapler validate "$bearnet_dmg"
```
