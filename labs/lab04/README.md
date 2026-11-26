# ЛР №4 — Інтеграція з NVD API та тестування (варіант 15)

Консольна утиліта шукає запис CVE у National Vulnerability Database (NVD CVE API 2.0),
перевіряє структуру відповіді, вибирає оцінку CVSS v3.1 і застосовує правило варіанта.

## Правило варіанта 15 — «Висока складність умов атаки»

`decision = "review"`, якщо у **тій самій** вибраній оцінці CVSS v3.1:

- `baseScore >= 8.0`, і
- `cvssData.attackComplexity == "HIGH"`.

`attackComplexity` (AC) описує умови поза контролем атакувальника, без яких атака неможлива
(`LOW` — особливих умов немає, `HIGH` — потрібна підготовка, наприклад обхід рандомізації чи MITM).

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Запуск (з кореня репозиторію)

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Мережевий режим (один ручний запит):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ NVD передається через змінну середовища `NVD_API_KEY`
(у заголовку `apiKey`, не в URL). Ключ у файлах проєкту не зберігається.

## Формат звіту

JSON-об'єкт із ключами: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`,
`score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`,
`decision` (`not_found` | `rejected` | `insufficient_data` | `review` | `other`).

Коди завершення: `0` — звіт сформовано; `1` — помилка отримання/читання/перевірки даних;
`2` — неправильні аргументи або номер варіанта.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє справжні запити Requests
і видаляє успадкований `NVD_API_KEY` перед кожним тестом.
