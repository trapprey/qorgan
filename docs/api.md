# HTTP API

Базовый адрес: `http://127.0.0.1:8000`. Интерактивная документация — `/api/docs`.

Все эндпоинты отчёта принимают язык: `?lang=ru` (по умолчанию) или `?lang=kk`. В чате язык передаётся полем `lang`.

## `POST /api/scans`

`multipart/form-data`, поле `file`. Ответ `202`:

```json
{"scan_id": "3f9c0a1b2d4e", "status": "running"}
```

Ошибки: `400` пустой файл, `413` больше лимита (`QORGAN_MAX_FILE_MB`, по умолчанию 64), `429` слишком часто.

## `GET /api/scans/{id}/events`

Server-Sent Events. События `log` (строка лога) и финальное `done`:

```
event: log
data: {"t": 0.004, "level": "warn", "source": "strings", "message": "найдено индикаторов в строках: 5"}

event: done
data: {"status": "done", "verdict": {"level": "malicious", "score": 97, ...}}
```

## `GET /api/scans/{id}`

Полный отчёт после завершения (во время работы — статус и лог):

```json
{
  "scan_id": "3f9c0a1b2d4e",
  "status": "done",
  "file": {"name": "накладная.pdf.exe", "type": "pe", "type_label": "Программа Windows (PE)", "sha256": "…"},
  "verdict": {"level": "malicious", "score": 97, "label": "Опасно", "headline": "…", "family": "Стиллер …",
              "advice": ["…"], "caveats": ["…"]},
  "findings": [{"rule_id": "QRG-CRED-001", "title": "…", "severity": "critical", "score": 0.88,
                "techniques": [{"id": "T1555.003", "name": "Credentials from Web Browsers"}],
                "evidence_ids": ["E6", "E7", "E10"]}],
  "evidence": [{"id": "E6", "source": "strings", "kind": "string", "value": "\\Google\\Chrome\\User Data\\Default\\Login Data",
                "location": "строки @0x600", "detail": "Путь к базе сохранённых паролей браузера",
                "tags": ["target:browser_credentials"]}],
  "facts": {"pe": {"arch": "x64", "imports": 6, "signed": false}},
  "log": [],
  "ai": {"text": "… [E6] …", "citations": ["E6"], "provider": "claude", "model": "claude-sonnet-5-5"}
}
```

`verdict.level`: `clean` (риск < 35), `suspicious` (35–69), `malicious` (≥ 70).

## `POST /api/scans/{id}/chat`

```json
{"question": "Куда он отправляет данные?", "lang": "ru", "history": [{"role": "user", "content": "…"}, {"role": "assistant", "content": "…"}]}
```

Ответ:

```json
{"text": "… api.telegram.org … [E10]", "citations": ["E10"], "provider": "claude", "model": "claude-sonnet-5-5"}
```

`removed_citations` появляется, если модель сослалась на несуществующие улики (они вырезаны из текста).
`409` — разбор ещё идёт.

## `DELETE /api/scans/{id}` · `GET /api/rules` · `GET /api/health`

Удаление отчёта (`204`), каталог правил, состояние сервиса (`ai`: `claude` | `offline`, `sandbox`: true/false).

## CLI для автоматизации

```bash
qorgan scan attachment.bin --json --fail-on suspicious   # код возврата 2 при «Подозрительно» и выше
```
