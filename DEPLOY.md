# Публичное развёртывание «Вектора»

Нужны Linux-хост с современным Docker Engine и Compose, домен с DNS
и доступ по SSH. Caddy публикует HTTP и HTTPS. Flask работает во внутренней сети.
[Публичный HTTPS в Caddy](https://caddyserver.com/docs/quick-starts/https)

## Подготовка

1. Направьте DNS домена на хост и откройте входящие TCP-порты 80 и 443.
   SSH ограничьте адресами администраторов или VPN. Административный порт
   8443 привязан к loopback и доступен через SSH-туннель.
2. На доверенной машине создайте отдельный УЦ и выпустите клиентский сертификат
   для каждого администратора. Закрытый ключ УЦ держите вне хоста и Git.
   На хост передайте публичный сертификат УЦ, клиентский сертификат и ключ
   установите на устройство администратора. Caddy требует сертификат
   устройства, Flask дополнительно требует пароль аккаунта.
   [Клиентская аутентификация в Caddy](https://caddyserver.com/docs/caddyfile/directives/tls#client_auth)
3. Скопируйте `.env.public.example` в `.env.public`. Укажите домен без
   схемы и порта и путь к сертификату УЦ. Caddy читает публичный сертификат
   от UID 10002. Запишите в `VECTOR_ADMIN_PROXY_TOKEN` результат
   `openssl rand -hex 32`. Это общий секрет Caddy и Flask для административных
   запросов после проверки клиентского сертификата. Ограничьте доступ к
   `.env.public` владельцем файла.
4. Используйте пустую базу для нового сайта или перенесите проверенную копию
   рабочих данных. Публичный профиль блокирует вход демонстрационных
   аккаунтов и запрещает `seed`. При использовании старой базы заявки в
   статусе `new` старше часа будут отменены. Существующие обычные аккаунты
   сохраняют доступ.

Пример выпуска клиентского сертификата на доверенной машине с OpenSSL.
Для каждого администратора выпустите отдельный сертификат.

```bash
umask 077
openssl req -new -x509 -newkey rsa:3072 -sha256 -days 730 \
  -subj '/CN=Vector Admin CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout admin-ca.key -out admin-ca.crt
openssl req -new -newkey rsa:3072 -subj '/CN=Vector Admin Device' \
  -keyout admin-device.key -out admin-device.csr
printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > admin-device.ext
openssl x509 -req -in admin-device.csr -CA admin-ca.crt -CAkey admin-ca.key \
  -CAcreateserial -days 90 -sha256 -extfile admin-device.ext -out admin-device.crt
openssl pkcs12 -export -in admin-device.crt -inkey admin-device.key -out admin-device.p12
```

Для исключения потерянного устройства замените доверенный УЦ,
перевыпустите клиентские сертификаты и смените пароль затронутого администратора.

## Запуск

```bash
docker compose -p vector-public --env-file .env.public -f compose.yaml -f compose.public.yaml config --quiet
docker compose -p vector-public --env-file .env.public -f compose.yaml -f compose.public.yaml up -d --build --wait
docker compose -p vector-public --env-file .env.public -f compose.yaml -f compose.public.yaml \
  exec app python manage.py create-admin --email admin@example.org
```

Сайт открывается по адресу `https://<ваш-домен>`. Для админки поднимите
туннель с рабочего устройства:

```bash
ssh -N -L 8443:127.0.0.1:8443 deploy@your-host
```

Админка находится на `https://localhost:8443/admin`. Через SSH скопируйте
публичный корневой сертификат Caddy из
`proxy:/data/caddy/pki/authorities/local/root.crt` командой `docker compose cp`
с теми же файлами конфигурации. Доверьте его на административном устройстве
для открытия адреса и выберите установленный клиентский сертификат.

## Приёмка на хосте

- Проверьте публичный TLS без локального сертификата. `GET /api/health`
  должен вернуть 200, публичные `/admin` и `/api/admin/registrations` — 404.
  Административный порт без клиентского сертификата должен отклонить соединение.
- Создайте аккаунт посетителя по имени пользователя, оставьте заявку и
  измените её статус через админку. Проверьте вход старого аккаунта по email.
- Сделайте копию SQLite и восстановите её в отдельное окружение. Команда
  читает согласованный снимок работающей базы через SQLite Backup API.
  Храните зашифрованные копии вне хоста, отдельно от ключей и сертификатов.

```bash
docker compose -p vector-public --env-file .env.public -f compose.yaml -f compose.public.yaml \
  exec app python manage.py backup
```

## Вход администратора по ключу на Render

Задайте `ADMIN_PASSKEY_ORIGIN` точным HTTPS-адресом сервиса без завершающего
слеша. Включите `SECURE_COOKIES=1` и добавьте домен в доверенные хосты.
`ADMIN_EMAIL` должен указывать на существующий профиль администратора в базе.
Пароль администратора в этом режиме не даёт доступ к панели и её API.

Для первого ключа сгенерируйте случайный код из 32 байт в виде 64 шестнадцатеричных
символов. Задайте его SHA-256 в `ADMIN_PASSKEY_SETUP_HASH` и время истечения
в Unix-секундах в `ADMIN_PASSKEY_SETUP_EXPIRES`. Введите исходный код на
`/admin/login` и подтвердите создание ключа на устройстве. После регистрации
того же ключа нужно отдельно подтвердить вход. Код перестаёт действовать после
первой регистрации. Переменные настройки можно удалить после неё.

Обычный вход посетителя остаётся на `/login`. Административная сессия живёт
до 30 минут. При утрате ключа владелец базы отзывает потерянную запись из
`admin_passkeys` и выдаёт новый одноразовый код. Удаление записи ключа
отзывает привязанные к ней административные сессии.

На Render для лимитов приложения используйте один экземпляр сервиса
и один процесс Gunicorn (явно укажите `--workers 1` в команде запуска).
Счётчики хранятся в памяти каждого процесса.

Caddy ограничивает заголовки, размер тела, длительность запросов и число
соединений к Flask. Лимиты по IP действуют в приложении. Если нужен лимит
до подключения к Caddy, используйте средства хостинга или внешнего шлюза
и отдельно проверьте передачу реального IP. Следите за свободным местом
и временем с последнего успешного восстановления.
