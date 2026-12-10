from pathlib import Path
import getpass
from sym import create_key, encrypt, decrypt
from asym import generate_rsa
from hybrid import encrypt as hybrid_encrypt, decrypt as hybrid_decrypt

def main():
    print("\\n=== CRYPTO-SUITE ===")
    print("1. Створити AES-ключ")
    print("2. AES-GCM шифрування тексту")
    print("3. AES розшифрування з outputs/encrypted.enc")
    print("4. Створити RSA-ключі")
    print("5. Гібридне шифрування data/message.txt")
    print("0. Вихід")
    choice = input("Ваш вибір: ").strip()
    if choice == "1":
        print("key_id:", create_key(getpass.getpass("Пароль: "), 256))
    elif choice == "2":
        kid = input("key_id: "); pw = getpass.getpass("Пароль: ")
        text = input("Текст: ").encode()
        Path("outputs").mkdir(exist_ok=True)
        Path("outputs/encrypted.enc").write_bytes(encrypt(text, kid, pw))
        print("Збережено outputs/encrypted.enc")
    elif choice == "3":
        pw = getpass.getpass("Пароль: ")
        data = decrypt(Path("outputs/encrypted.enc").read_bytes(), pw)
        print("Розшифровано:", data.decode(errors="replace"))
    elif choice == "4":
        name = input("Ім'я ключа [alice]: ") or "alice"
        pw = getpass.getpass("Пароль приватного ключа: ")
        print(generate_rsa(name, 2048, pw))
    elif choice == "5":
        pub = input("Шлях до відкритого ключа [keys/alice_pub.pem]: ") or "keys/alice_pub.pem"
        source = Path("data/message.txt")
        if not source.exists(): source.write_text("Тестове повідомлення crypto-suite", encoding="utf-8")
        Path("outputs/hybrid.pkg").write_bytes(hybrid_encrypt(pub, source.read_bytes()))
        print("Збережено outputs/hybrid.pkg")
    elif choice == "0": return
    else: print("Невідомий пункт меню")

if __name__ == "__main__": main()
