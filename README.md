# Програмування скриптовими мовами — Лабораторні роботи №1–5

**Студент:** Телеуца Владислав Валерійович  
**Група:** КБ-204  
**Спеціальність:** Кібербезпека  
**Варіант:** 5 (№20 у списку → `20 mod 15 = 5`, задано в `shared/student.py`)

Репозиторій містить вихідний код, тестові набори та документацію для всіх п'яти лабораторних робіт із дисципліни «Програмування скриптовими мовами» (Python).

## Зміст лабораторних робіт

| ЛР | Тема | Основні технології | Документація |
|----|------|--------------------|--------------|
| **ЛР №1** | Основи Python: аналіз паролів, контроль доступу, хешування, CSV та JSON-логування | Стандартна бібліотека Python (`csv`, `json`, `hashlib`) | `labs/lab01/` |
| **ЛР №2** | ООП-модель облікових записів та сканер доступності мережевих сервісів | ООП, `dataclasses`, `argparse`, `socket`, `logging` | `labs/lab02/` |
| **ЛР №3** | Веб-застосунок обліку спрацювань засобів захисту (CRUD API + SQLite) | FastAPI, Uvicorn, Pydantic, SQLite | [labs/lab03/README.md](labs/lab03/README.md) |
| **ЛР №4** | Робота з Web API (NVD CVE API 2.0) та автоматизоване тестування | `requests`, `pytest`, CLI (`argparse`) | [labs/lab04/README.md](labs/lab04/README.md) |
| **ЛР №5** | Парсинг локальних HTML-сторінок та статистичний аналіз даних | Beautiful Soup, pandas, NumPy, SciPy, `pytest` | [labs/lab05/README.md](labs/lab05/README.md) |

## Структура репозиторію

```text
.
├── labs/
│   ├── lab01/          # ЛР №1: базові скрипти, обробка CSV/JSON
│   ├── lab02/          # ЛР №2: ООП-модель та сканер доступності сервісів
│   ├── lab03/          # ЛР №3: REST API на FastAPI + SQLite + seed/scenarios
│   ├── lab04/          # ЛР №4: клієнт NVD CVE API, аналіз CVSS v3.1, pytest
│   └── lab05/          # ЛР №5: парсинг HTML, очищення даних, статистика, pytest
├── shared/
│   └── student.py      # дані студента та номер варіанта (VARIANT_NUMBER = 5)
├── requirements.txt    # залежності для всіх лабораторних робіт
└── README.md
```

## Встановлення

Усі команди виконуються **з кореня репозиторію** у віртуальному середовищі Python 3.12+:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Швидкий запуск

### ЛР №1
```bash
python -m labs.lab01.main
```

### ЛР №2
```bash
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --targets labs/lab02/data/data_v05/targets.json
```

### ЛР №3
```bash
python -m labs.lab03.database
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```
Детальний опис маршрутів і перевірки сценаріїв: [labs/lab03/README.md](labs/lab03/README.md).

### ЛР №4
```bash
# Локальний режим (без мережі)
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json

# Автотести
python -m pytest labs/lab04/tests -q
```
Детальніше: [labs/lab04/README.md](labs/lab04/README.md).

### ЛР №5
```bash
# Запуск пайплайну (після розпакування lab5_data.zip у labs/lab05/data/variant_05)
python -m labs.lab05.main --input-dir labs/lab05/data/variant_05 --output-dir labs/lab05/results/run_01

# Автотести
python -m pytest labs/lab05/tests -q
```
Детальніше: [labs/lab05/README.md](labs/lab05/README.md).

## Перевірка стилю коду (Ruff)

```bash
ruff check .
ruff format --check .
```
