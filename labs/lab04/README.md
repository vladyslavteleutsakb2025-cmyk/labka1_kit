# Лабораторна робота №4. Web API та автоматизоване тестування

**Студент:** Телеуца Владислав Валерійович, група КБ-204
**Варіант:** 5 (`shared/student.py` → `VARIANT_NUMBER = 5`)

Консольна утиліта шукає запис про вразливість у NVD за ідентифікатором CVE,
перевіряє відповідь, вибирає оцінку CVSS v3.1, застосовує правило варіанта та
друкує JSON-звіт. Для розроблення й тестів використовується синтетична
відповідь `data/nvd_sample.json` (запис `CVE-2099-10001`), мережа не потрібна.

## Правило варіанта 5

Напрям відбору для ручного огляду: **високий вплив на конфіденційність**.

```
score >= 7.0  і  cvssData["confidentialityImpact"] == "HIGH"
```

Обидві умови перевіряються в **одній і тій самій** вибраній оцінці CVSS v3.1.
`confidentialityImpact` описує, наскільки успішна атака впливає на
конфіденційність даних: `NONE` — без впливу, `LOW` — часткове розкриття,
`HIGH` — повна втрата конфіденційності. Поріг 7.0 — навчальний параметр, а не
нова категорія CVSS. Рішення `review` означає лише відповідність цьому
навчальному правилу, а не реальний пріоритет усунення.

## Встановлення

Усі команди виконуються з кореня репозиторію, у віртуальному середовищі з
Python 3.12+:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install requests pytest ruff
pip freeze                       # зафіксуйте версії у requirements.txt
```

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Мережевий режим (один ручний запит до NVD CVE API 2.0):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ NVD передається через змінну середовища (у файли проєкту
його не записуйте); він надсилається лише в заголовку `apiKey`:

```bash
export NVD_API_KEY="<ваш ключ>"      # Windows PowerShell: $env:NVD_API_KEY="..."
```

Аргументи: `--cve` (обов'язковий, повний збіг із `CVE-[0-9]{4}-[0-9]{4,}`,
регістр має значення) і `--input` (шлях до локального JSON у форматі відповіді
NVD; за його наявності мережевих запитів немає).

### Коди завершення

| Код | Значення |
|-----|----------|
| 0 | дані опрацьовано, звіт сформовано (зокрема `not_found`, `rejected`, `insufficient_data`) |
| 1 | помилка отримання, читання чи перевірки даних (повідомлення у `stderr`) |
| 2 | неправильні аргументи або некоректний `VARIANT_NUMBER` |

На успіху в `stdout` друкується лише один JSON-об'єкт звіту.

## Формат звіту

Завжди присутні всі ключі; відсутні значення — `null`.

| Ключ | Значення |
|------|----------|
| `cve_id` | запитаний ідентифікатор |
| `variant` | номер варіанта |
| `description` | перший непорожній опис англійською або `null` |
| `vuln_status` | `vulnStatus` з NVD або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | `baseScore` вибраної оцінки або `null` |
| `score_source` | `source` вибраної оцінки або `null` |
| `vector` | `vectorString` вибраної оцінки або `null` |
| `rule` | `{"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"}` |
| `observed` | значення `confidentialityImpact` у вибраній оцінці або `null` |
| `decision` | `not_found`, `rejected`, `insufficient_data`, `review` або `other` |

Порядок визначення `decision`: запис не знайдено → `not_found`; статус
`Rejected` → `rejected`; немає статусу, оцінки v3.1 або поля
`confidentialityImpact` → `insufficient_data`; `score >= 7.0` і
`HIGH` → `review`; інакше → `other`.

## Вибір оцінки та перевірка даних

* Аналізується лише `metrics.cvssMetricV31`; інші версії CVSS ігноруються,
  оцінка з вектора не перераховується.
* Береться перший елемент із `type = "Primary"`, а якщо його немає — перший
  елемент списку. Число й ознака завжди беруться з однієї оцінки.
* `Rejected` і відсутній `vulnStatus` — оцінки не аналізуються.
* Відсутні `metrics`, `cvssMetricV31` чи порожній список — брак даних
  (`insufficient_data`); `null` або неправильний тип — помилка (код 1).
* `baseScore` — скінченне число 0–10, не `bool`, не рядок. Його відсутність у
  вибраній оцінці вважається порушенням структури (поле обов'язкове за схемою
  NVD), а не браком даних.
* Відсутнє поле `confidentialityImpact` — `insufficient_data`; `null` або
  значення поза `NONE`/`LOW`/`HIGH` — помилка.
* HTTP-помилка (зокрема 404) не плутається з порожнім результатом пошуку.

## Структура

```
labs/lab04/
├── main.py          # аргументи, виклик функцій, повідомлення, коди завершення
├── api_client.py    # заголовки та один GET-запит
├── analysis.py      # перевірка даних і правила всіх 15 варіантів
├── data/nvd_sample.json
├── tests/           # conftest.py, test_analysis.py, test_api_client.py, test_cli.py
└── README.md
```

## Тести та стиль

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: фікстура `isolated_environment`
(`tests/conftest.py`) видаляє `NVD_API_KEY` і забороняє
`requests.sessions.Session.request`. Покрито: поріг (6.9 / 7.0 / 9.8) та ознаку
`HIGH`/`LOW`/`NONE`, `not_found`, `rejected`, відсутні й некоректні дані,
пріоритет `Primary`, заголовки з вигаданим ключем і без нього, `timeout`,
`allow_redirects=False`, мережеві й HTTP-помилки, локальний запуск, помилки
файла, аргументи CLI та некоректний номер варіанта.

Експеримент (необов'язковий): тимчасово замініть у `analysis.build_report`
`>=` на `>` — тест `test_decision_for_threshold_and_expected_value` для
`7.0 / HIGH` має впасти. Після цього поверніть `>=`.
