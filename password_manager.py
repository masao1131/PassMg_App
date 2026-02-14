#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
シンプルなパスワードマネージャー
CLIベースでパスワードの生成、保存、検索機能を提供
"""

VERSION = "1.0.0"

import json
import os
import secrets
import string
import base64
from getpass import getpass
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class PasswordManager:
    def __init__(self, data_file='passwords.enc'):
        self.data_file = data_file
        self.salt_file = 'salt.key'
        self.cipher = None
        self.passwords = {}
        
    def _derive_key(self, master_password, salt):
        """マスターパスワードから暗号化キーを生成"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = kdf.derive(master_password.encode())
        # Fernet用にbase64エンコード
        return Fernet(base64.urlsafe_b64encode(key))
    
    def _get_or_create_salt(self):
        """ソルトの取得または作成"""
        if os.path.exists(self.salt_file):
            with open(self.salt_file, 'rb') as f:
                return f.read()
        else:
            salt = os.urandom(16)
            with open(self.salt_file, 'wb') as f:
                f.write(salt)
            return salt
    
    def initialize(self, master_password):
        """マスターパスワードでシステムを初期化"""
        salt = self._get_or_create_salt()
        self.cipher = self._derive_key(master_password, salt)
        self._load_passwords()
    
    def _load_passwords(self):
        """暗号化されたパスワードファイルを読み込み"""
        if os.path.exists(self.data_file):
            try:
                with open(self.data_file, 'rb') as f:
                    encrypted_data = f.read()
                decrypted_data = self.cipher.decrypt(encrypted_data)
                self.passwords = json.loads(decrypted_data.decode())
                print("✓ パスワードデータを読み込みました")
                print(f"✓ {len(self.passwords)}件のサービスが登録されています")
            except Exception as e:
                print("\n❌ エラー: マスターパスワードが間違っています")
                raise ValueError("マスターパスワードが正しくありません")
        else:
            print("✓ 新規パスワードマネージャーを初期化しました")
            self.passwords = {}
    
    def _save_passwords(self):
        """パスワードを暗号化して保存"""
        data = json.dumps(self.passwords, ensure_ascii=False, indent=2)
        encrypted_data = self.cipher.encrypt(data.encode())
        with open(self.data_file, 'wb') as f:
            f.write(encrypted_data)
        return True
    
    def generate_password(self, length=16, use_special=True):
        """安全なランダムパスワードを生成"""
        characters = string.ascii_letters + string.digits
        if use_special:
            characters += string.punctuation
        
        # より安全な乱数生成器を使用
        password = ''.join(secrets.choice(characters) for _ in range(length))
        
        # 最低1つずつ含まれるように保証
        if not any(c.isupper() for c in password):
            password = secrets.choice(string.ascii_uppercase) + password[1:]
        if not any(c.islower() for c in password):
            password = secrets.choice(string.ascii_lowercase) + password[1:]
        if not any(c.isdigit() for c in password):
            password = secrets.choice(string.digits) + password[1:]
        if use_special and not any(c in string.punctuation for c in password):
            password = secrets.choice(string.punctuation) + password[1:]
        
        return password
    
    def add_password(self, service, username, password=None, length=16):
        """パスワードを追加または更新"""
        if password is None:
            password = self.generate_password(length)
            print(f"✓ 生成されたパスワード: {password}")
        
        self.passwords[service] = {
            'username': username,
            'password': password
        }
        
        if self._save_passwords():
            print(f"✓ {service} のパスワードを保存しました")
            return True
        else:
            # 保存失敗時はメモリ上のデータも戻す
            del self.passwords[service]
            return False
    
    def get_password(self, service):
        """サービスのパスワードを取得"""
        if service in self.passwords:
            data = self.passwords[service]
            return data
        else:
            return None
    
    def search_passwords(self, query):
        """サービス名を検索"""
        results = []
        query_lower = query.lower()
        for service in self.passwords.keys():
            if query_lower in service.lower():
                results.append(service)
        return results
    
    def list_all_services(self):
        """全サービスのリストを表示"""
        return list(self.passwords.keys())
    
    def delete_password(self, service):
        """パスワードを削除"""
        if service in self.passwords:
            backup = self.passwords[service]  # バックアップ
            del self.passwords[service]
            
            if self._save_passwords():
                print(f"✓ {service} のパスワードを削除しました")
                return True
            else:
                # 保存失敗時は復元
                self.passwords[service] = backup
                return False
        return False
    
    def create_backup(self):
        """データファイルのバックアップを作成"""
        if not os.path.exists(self.data_file):
            print("バックアップするデータがありません")
            return False
        
        from datetime import datetime
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = f"passwords_backup_{timestamp}.enc"
        
        import shutil
        shutil.copy2(self.data_file, backup_file)
        shutil.copy2(self.salt_file, f"salt_backup_{timestamp}.key")
        
        print(f"✓ バックアップを作成しました:")
        print(f"  - {backup_file}")
        print(f"  - salt_backup_{timestamp}.key")
        return True


def main():
    """メインのCLIインターフェース"""
    pm = PasswordManager()
    
    print("=" * 50)
    print(f"  パスワードマネージャー v{VERSION}")
    print("=" * 50)
    
    # マスターパスワードの入力（3回まで試行可能）
    max_attempts = 3
    authenticated = False
    
    for attempt in range(1, max_attempts + 1):
        if attempt > 1:
            print(f"\n試行 {attempt}/{max_attempts}")
        
        master_password = getpass("マスターパスワードを入力: ")
        
        try:
            pm.initialize(master_password)
            authenticated = True
            break  # 成功したらループを抜ける
        except ValueError:
            if attempt < max_attempts:
                print("もう一度お試しください。")
            else:
                print("\n" + "=" * 50)
                print("試行回数の上限に達しました。")
                print("安全のため、プログラムを終了します。")
                print("=" * 50)
                return
    
    if not authenticated:
        return
    
    while True:
        print("\n" + "=" * 50)
        print("1. 新しいパスワードを追加")
        print("2. パスワードを検索")
        print("3. 全サービス一覧")
        print("4. パスワードを生成のみ")
        print("5. パスワードを削除")
        print("6. バックアップを作成")
        print("0. 終了")
        print("=" * 50)
        
        choice = input("選択してください: ").strip()
        
        if choice == '1':
            service = input("サービス名: ").strip()
            username = input("ユーザー名/メール: ").strip()
            
            use_generated = input("パスワードを自動生成しますか？ (y/n): ").strip().lower()
            
            if use_generated == 'y':
                length_input = input("パスワードの長さ (デフォルト16): ").strip()
                length = int(length_input) if length_input.isdigit() else 16
                pm.add_password(service, username, length=length)
            else:
                password = getpass("パスワードを入力: ")
                pm.add_password(service, username, password)
        
        elif choice == '2':
            query = input("検索するサービス名: ").strip()
            results = pm.search_passwords(query)
            
            if results:
                print(f"\n検索結果: {len(results)}件")
                for i, service in enumerate(results, 1):
                    print(f"{i}. {service}")
                
                select = input("\n詳細を見る番号 (0でキャンセル): ").strip()
                if select.isdigit() and 0 < int(select) <= len(results):
                    service = results[int(select) - 1]
                    data = pm.get_password(service)
                    print(f"\n--- {service} ---")
                    print(f"ユーザー名: {data['username']}")
                    print(f"パスワード: {data['password']}")
            else:
                print("該当するサービスが見つかりませんでした")
        
        elif choice == '3':
            services = pm.list_all_services()
            if services:
                print(f"\n保存済みサービス ({len(services)}件):")
                for i, service in enumerate(services, 1):
                    print(f"{i}. {service}")
            else:
                print("まだパスワードが保存されていません")
        
        elif choice == '4':
            length_input = input("パスワードの長さ (デフォルト16): ").strip()
            length = int(length_input) if length_input.isdigit() else 16
            password = pm.generate_password(length)
            print(f"\n生成されたパスワード: {password}")
        
        elif choice == '5':
            service = input("削除するサービス名: ").strip()
            if pm.delete_password(service):
                pass
            else:
                print("該当するサービスが見つかりませんでした")
        
        elif choice == '6':
            pm.create_backup()
        
        elif choice == '0':
            print("終了します")
            break
        
        else:
            print("無効な選択です")


if __name__ == '__main__':
    main()
