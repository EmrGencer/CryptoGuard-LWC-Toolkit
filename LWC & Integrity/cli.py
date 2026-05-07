import os
import sys
import shutil
from lwc_crypto import AsconBlockCipher, ElephantBlockCipher, CBCMode, OFBMode
from integrity import FileSealer

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_header():
    clear_screen()
    print("=" * 60)
    print("      LWC (ASCON & ELEPHANT) VE DOSYA BÜTÜNLÜĞÜ ARACI")
    print("=" * 60)
    print("Antigravity Felsefesi - Güvenli, Hafif, Hızlı\n")

def get_file_path(prompt, allow_dir=False):
    while True:
        path = input(prompt)
        # Windows formatındaki yolların başındaki ve sonundaki boşlukları ve tırnakları temizle
        path = path.strip().strip('"\'') 
        if os.path.isfile(path):
            return path
        elif os.path.isdir(path):
            if allow_dir:
                return path
            else:
                print("[-] Hata: Bu işlem için klasör seçemezsiniz. Lütfen şifresi/mührü çözülecek spesifik bir DOSYAYI sürükleyin.")
        else:
            print("[-] Dosya/Klasör bulunamadı, lütfen geçerli bir yol girin.")

def process_encryption(is_encrypt):
    print_header()
    print(f"--- {'ŞİFRELEME' if is_encrypt else 'DEŞİFRELEME'} ---")
    file_path = get_file_path("İşlem yapılacak dosya/klasör yolunu girin: ", allow_dir=is_encrypt)
    
    key_str = input("Gizli Anahtar (Max 16 karakter): ")
    
    key = key_str.encode('utf-8')
    if len(key) < 16:
        key = key.ljust(16, b'\0')
    elif len(key) > 16:
        key = key[:16]
        
    print("\nAlgoritmalar:\n1. ASCON-128 (Feistel Block)\n2. Elephant (LFSR Block)")
    algo_choice = input("Seçiminiz (1/2): ")
    cipher = AsconBlockCipher(key) if algo_choice == '1' else ElephantBlockCipher(key)
    
    print("\nModlar:\n1. CBC (Cipher Block Chaining)\n2. OFB (Output Feedback)")
    mode_choice = input("Seçiminiz (1/2): ")
    mode = CBCMode(cipher) if mode_choice == '1' else OFBMode(cipher)
    
    temp_zip = None
    if is_encrypt and os.path.isdir(file_path):
        print("\n[*] Klasör algılandı! İçeriği tek parça halinde şifrelemek için otomatik ZIP'leniyor...")
        temp_zip = shutil.make_archive(file_path, 'zip', file_path)
        file_path = temp_zip

    try:
        with open(file_path, 'rb') as f:
            content = f.read()
            
        if is_encrypt:
            iv = os.urandom(16)
            result_data = iv + mode.encrypt(content, iv)
            out_path = file_path + ".enc"
            print("\n[+] Şifreleme tamamlandı!")
        else:
            iv = content[:16]
            ciphertext = content[16:]
            result_data = mode.decrypt(ciphertext, iv)
            if file_path.endswith(".enc"):
                out_path = file_path[:-4] + "_dec" + os.path.splitext(file_path[:-4])[1]
            else:
                out_path = file_path + "_dec"
            print("\n[+] Deşifreleme tamamlandı!")
            
        with open(out_path, 'wb') as f:
            f.write(result_data)
            
        # Orijinal klasörü şifrelerken geçici olarak oluşturduğumuz ZIP dosyasını temizleyelim
        if temp_zip and os.path.exists(temp_zip):
            os.remove(temp_zip)
            
        print(f"[+] Çıktı dosyası oluşturuldu: {out_path}")
        if is_encrypt and temp_zip:
            print(f"[*] Not: Klasörünüz şifrelendi ve '{os.path.basename(out_path)}' isimli tek bir dosyaya dönüştürüldü.")
        
    except Exception as e:
        print(f"\n[-] Hata oluştu: {str(e)}")
        if temp_zip and os.path.exists(temp_zip):
            os.remove(temp_zip) # Hata olursa da geçici zipi sil
        
    input("\nDevam etmek için Enter'a basın...")

def process_integrity(is_seal):
    print_header()
    print(f"--- DOSYA {'MÜHÜRLEME' if is_seal else 'DOĞRULAMA'} ---")
    file_path = get_file_path("İşlem yapılacak dosya/klasör yolunu girin: ", allow_dir=is_seal)
    
    key_str = input("Gizli Anahtar (Max 16 karakter): ")
    user_id = input("Kullanıcı ID (Örn: admin_01): ")
    
    print("\nMühür Algoritması:\n1. ASCON-128\n2. Elephant")
    algo_choice = input("Seçiminiz (1/2): ")
    algo = 'ASCON' if algo_choice == '1' else 'Elephant'
    
    print("\nMod:\n1. CBC\n2. OFB")
    mode_choice = input("Seçiminiz (1/2): ")
    mode = 'CBC' if mode_choice == '1' else 'OFB'
    
    sealer = FileSealer(key_str, user_id, algo, mode)
    
    temp_zip = None
    if is_seal and os.path.isdir(file_path):
        print("\n[*] Klasör algılandı! Mühürlemeden önce otomatik ZIP'leniyor...")
        temp_zip = shutil.make_archive(file_path, 'zip', file_path)
        file_path = temp_zip
        
    try:
        if is_seal:
            sealer.seal_file(file_path)
            print(f"\n[+] Klasör başarıyla mühürlendi! Mühür sonuna eklendi.")
            if temp_zip:
                print(f"[*] Not: Klasörünüz paketlendi ve mühürlü hali '{os.path.basename(temp_zip)}' olarak oluşturuldu.")
        else:
            is_valid, original_data = sealer.verify_file(file_path)
            if is_valid:
                print("\n[+] DOĞRULAMA BAŞARILI: Veri bütünlüğü bozulmamış ve ID eşleşiyor.")
                choice = input("Orijinal içeriği mühürsüz olarak kaydetmek ister misiniz? (E/H): ")
                if choice.lower() == 'e':
                    out_path = file_path + ".verified"
                    with open(out_path, 'wb') as f:
                        f.write(original_data)
                    print(f"[+] Mühürsüz dosya oluşturuldu: {out_path}")
                    
    except ValueError as ve:
        print(f"\n[!] GÜVENLİK UYARISI: {str(ve)}")
    except Exception as e:
        print(f"\n[-] Hata oluştu: {str(e)}")
        
    input("\nDevam etmek için Enter'a basın...")

def main_menu():
    while True:
        print_header()
        print("Lütfen bir işlem seçin:")
        print("1. Dosya/Klasör Şifrele (Encrypt)")
        print("2. Dosya Deşifrele (Decrypt)")
        print("3. Dosyayı/Klasörü Mühürle (Seal - Integrity Check İçin)")
        print("4. Dosya Bütünlüğünü Doğrula (Verify)")
        print("5. Çıkış")
        
        choice = input("\nSeçiminiz: ")
        
        if choice == '1':
            process_encryption(True)
        elif choice == '2':
            process_encryption(False)
        elif choice == '3':
            process_integrity(True)
        elif choice == '4':
            process_integrity(False)
        elif choice == '5':
            print("Çıkış yapılıyor...")
            sys.exit(0)
        else:
            print("Geçersiz seçim, tekrar deneyin.")
            import time
            time.sleep(1)

if __name__ == "__main__":
    main_menu()
