# crypto-suite — симетричне, асиметричне та гібридне шифрування

Навчальний Python-проєкт для демонстрації AES-GCM, AES-CBC+HMAC, RSA-OAEP,
RSA-PSS, ECDSA та гібридного шифрування RSA-OAEP + AES-256-GCM.

## Встановлення

```bash
py -m venv .venv
.venv\\Scripts\\activate
py -m pip install -r requirements.txt
```

## Запуск

```bash
py demo.py
py cli.py
py -m unittest discover -s tests -v
py benchmark.py --quick
```

## Структура

- `sym.py` — AES-GCM, AES-CBC+HMAC, створення та ротація AES-ключів.
- `asym.py` — RSA-OAEP, RSA-PSS, ECDSA та робота з PEM.
- `hybrid.py` — гібридне шифрування RSA + AES-GCM.
- `logger.py` — журнал подій JSON Lines із маскуванням секретів.
- `errors.py` — спеціалізовані класи помилок.
- `cli.py` — консольне меню.
- `benchmark.py` — просте порівняння швидкодії.
- `demo.py` — автоматична демонстрація.
- `tests/` — автоматизовані модульні тести.

## Важливо

Це навчальний приклад, а не готова система для захисту продуктивних даних.
Не додавайте до GitHub приватні ключі, паролі, реальні журнали чи файли з
конфіденційною інформацією. `keystore.json`, приватні ключі та результати
роботи виключені через `.gitignore`.
