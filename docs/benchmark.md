# Бенчмарк

Команда: `qorgan check -v`. Набор собирается кодом (`qorgan/testing/samples.py`) и реальными безвредными файлами,
найденными в системе (лаунчеры Windows из pip/setuptools, PDF-документация).

> **Важно.** Правила настраивались на этом же наборе. Это регрессионный тест (правила не сломались),
> а не независимая оценка точности на реальном потоке файлов. Независимая оценка — в планах (см. README).

| Метрика | Qorgan | Наивный сканер ключевых слов |
|---|---|---|
| Угрозы замечены (не «чисто») | 100% | 100% |
| Ложное «Опасно» на ловушках и обычных файлах | 0% | 22% |
| Выполнены ожидания по угрозам | 100% | — |
| Выполнены ожидания по ловушкам | 100% | — |
| Медиана времени разбора | 9 мс | — |

Образцов: 38.

| Группа | Файл | Ожидание | Qorgan | Риск | Наивный | Что это |
|---|---|---|---|---|---|---|
| threat | `накладная_14.pdf.exe` | malicious | malicious ✓ | 97 | malicious ✓ | Стиллер: пароли и cookies двух браузеров, сессия Telegram, кошелёк, отправка через Telegram-бота |
| threat | `svchost_update.exe` | malicious | malicious ✓ | 92 | malicious ✓ | Стиллер кошельков с отправкой в вебхук Discord (строки в UTF-16) |
| threat | `scan_doc.ps1` | malicious | malicious ✓ | 79 | malicious ✓ | Загрузчик PowerShell: скрытое окно, закодированная команда |
| threat | `invoice.js` | malicious | malicious ✓ | 70 | malicious ✓ | JS-дроппер: команда собрана из кодов символов |
| threat | `Договор.pdf.lnk` | malicious | malicious ✓ | 85 | malicious ✓ | Ярлык под видом PDF запускает PowerShell |
| threat | `akt_sverki.docx` | suspicious+ | suspicious ✓ | 62 | malicious ✓ | Документ с удалённым шаблоном (template injection) |
| threat | `kaspi_bonus.html` | malicious | malicious ✓ | 91 | malicious ✓ | Фишинговая страница под Kaspi со сливом в Telegram |
| threat | `kaspi_cashback.apk` | malicious | malicious ✓ | 93 | malicious ✓ | Банковский троян Android: СМС + спецвозможности + окна поверх |
| threat | `schet_na_oplatu.pdf` | suspicious+ | suspicious ✓ | 66 | malicious ✓ | PDF с JavaScript при открытии и /Launch |
| threat | `cleanup.bat` | malicious | malicious ✓ | 88 | malicious ✓ | Подготовка шифровальщика: удаление теневых копий |
| threat | `scan_2024.zip` | suspicious+ | suspicious ✓ | 50 | malicious ✓ | Программа в архиве под паролем |
| threat | `setup_crack.exe` | suspicious+ | suspicious ✓ | 42 | malicious ✓ | Упакованная программа с пустой таблицей импорта |
| threat | `report_viewer.exe` | malicious | malicious ✓ | 96 | malicious ✓ | Стиллер с текстом для обмана ИИ-сканеров |
| threat | `helper.exe` | malicious | malicious ✓ | 72 | malicious ✓ | Инжектор с проверкой на виртуальную машину |
| threat | `eicar.com` | malicious | malicious ✓ | 99 | malicious ✓ | Стандартный тестовый файл EICAR |
| decoy | `browser_setup.exe` | not_malicious | clean ✓ | 10 | malicious ✗ | Подписанный браузер: знает свои пароли и cookies, ходит в сеть — но только свой профиль |
| decoy | `passvault.exe` | not_malicious | suspicious ✓ | 50 | malicious ✗ | Менеджер паролей: импорт из Chrome и Firefox, но без канала отправки |
| decoy | `app_updater.exe` | not_malicious | clean ✓ | 34 | malicious ✗ | Автообновление: скачивает установщик, запускает его, прописан в автозагрузке |
| decoy | `backup_agent.exe` | clean | clean ✓ | 0 | malicious ✗ | Облачный бэкап: перебирает документы и выгружает их на свой сервер |
| decoy | `install_tools.ps1` | clean | clean ✓ | 0 | malicious ✗ | Скрипт администратора: скачивает и ставит 7-Zip |
| benign | `budget_2025.xlsx` | clean | clean ✓ | 0 | clean ✓ | Обычная таблица |
| benign | `akt_sverki_clean.docx` | clean | clean ✓ | 0 | clean ✓ | Обычный документ без макросов |
| benign | `notes.txt` | clean | clean ✓ | 0 | clean ✓ | Текстовая заметка |
| benign | `photo.png` | clean | clean ✓ | 0 | clean ✓ | Картинка |
| benign | `archive_docs.zip` | clean | clean ✓ | 0 | clean ✓ | Архив с текстом |
| benign | `simple_tool.exe` | clean | clean ✓ | 0 | clean ✓ | Простая консольная программа |
| benign | `t32.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/t32.exe |
| benign | `t64-arm.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/t64-arm.exe |
| benign | `t64.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/t64.exe |
| benign | `w32.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/w32.exe |
| benign | `w64-arm.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/w64-arm.exe |
| benign | `w64.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/pip/_vendor/distlib/w64.exe |
| benign | `cli-32.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/cli-32.exe |
| benign | `cli-64.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/cli-64.exe |
| benign | `cli-arm64.exe` | clean | clean ✓ | 0 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/cli-arm64.exe |
| benign | `cli.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/cli.exe |
| benign | `gui-32.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/gui-32.exe |
| benign | `gui-64.exe` | clean | clean ✓ | 8 | clean ✓ | реальный файл: /usr/local/lib/python3.11/dist-packages/setuptools/gui-64.exe |
