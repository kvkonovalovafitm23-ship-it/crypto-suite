import argparse, os, time
from sym import create_key, encrypt, decrypt

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    password = "Benchmark-Password!"
    kid = create_key(password, max_uses=100000)
    sizes = [1024, 100*1024] if args.quick else [1024, 100*1024, 1024*1024, 10*1024*1024]
    print("Розмір | GCM шифрування, мс | GCM розшифрування, мс")
    for size in sizes:
        data = os.urandom(size)
        t = time.perf_counter(); blob = encrypt(data, kid, password); enc = (time.perf_counter()-t)*1000
        t = time.perf_counter(); decrypt(blob, password); dec = (time.perf_counter()-t)*1000
        print(f"{size} | {enc:.3f} | {dec:.3f}")
if __name__ == "__main__": main()
