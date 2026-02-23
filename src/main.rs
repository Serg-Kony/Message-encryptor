mod crypto;
mod storage;
mod auth;
mod ui;
mod about;


use crate::storage::ContactsVault;
use rand::{RngCore, thread_rng};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

fn main() {
    println!("--- SHIFR ---");
    let mut master_pass = ui::get_input("Введите пароль для доступа: ");

    // Логика "Паник-пароля"
    if master_pass == "0000" {
        let _ = std::fs::remove_file(storage::STORAGE_FILE);
        let _ = std::fs::remove_file(auth::AUTH_FILE);
        println!("Данные стерты. Выход.");
        return;
    }

    if !auth::check_password(&master_pass) {
        println!("Доступ запрещен.");
        return;
    }

    // Загружаем сейф. Если файла нет - создаем пустой.
    let mut vault = ContactsVault::load(&master_pass).unwrap_or_default();
    println!("Сессия открыта.");

    loop {
        ui::print_menu();
        let choice = ui::get_input("");

        match choice.as_str() {
            "1" => {
                // Список и добавление контактов
                println!("\n--- КОНТАКТЫ ---");
                if vault.entries.is_empty() { println!("(пусто)"); }
                for (i, (n, k)) in vault.entries.iter().enumerate() {
                    println!("{}. {}: [{}]", i + 1, n, k);
                }

                let new_name = ui::get_input("\nДобавить (имя или Enter для отмены): ");
                if !new_name.is_empty() {
                    let mut k = [0u8; 32]; 
                    thread_rng().fill_bytes(&mut k);
                    let k_b64 = B64.encode(k);
                    vault.entries.insert(new_name.clone(), k_b64.clone());
                    println!("[СОЗДАН КЛЮЧ ДЛЯ {}]: {}", new_name, k_b64);
                }
            },

            "2" => {
                // ШИФРОВАНИЕ
                if let Some((name, key_b64)) = ui::select_from_vault(&vault) {
                    let msg = ui::get_input("Текст сообщения: ");
                    
                    // Извлекаем ключ из Base64
                    let k_bytes = B64.decode(key_b64).expect("Ошибка ключа");
                    let mut key_arr = [0u8; 32];
                    key_arr.copy_from_slice(&k_bytes);
                    let final_key = crypto::SecureKey(key_arr);

                    // Генерируем случайную соль и нонс для этого сообщения
                    let mut salt_bytes = [0u8; 16];
                    let mut nonce_bytes = [0u8; 12];
                    thread_rng().fill_bytes(&mut salt_bytes);
                    thread_rng().fill_bytes(&mut nonce_bytes);
                    
                    // Нам нужна соль как строка для формирования посылки
                    let salt_str = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(salt_bytes);

                    let ciphertext = crypto::encrypt(msg.as_bytes(), &final_key, &nonce_bytes);
                    
                    let output = format!("{}:{}:{}", 
                        salt_str, 
                        B64.encode(nonce_bytes), 
                        B64.encode(ciphertext)
                    );
                    
                    println!("\n[БЛОК ДЛЯ {}]:\n{}", name, output);
                }
            },

            "3" => {
                // ДЕШИФРОВКА
                let encoded_input = ui::get_input("\nВставьте зашифрованное сообщение: ");
                let parts: Vec<&str> = encoded_input.split(':').collect();
                
                if parts.len() == 3 {
                    println!("Кого расшифровываем?");
                    if let Some((_name, key_b64)) = ui::select_from_vault(&vault) {
                        let k_bytes = B64.decode(key_b64).unwrap();
                        let mut key_arr = [0u8; 32];
                        key_arr.copy_from_slice(&k_bytes);
                        let final_key = crypto::SecureKey(key_arr);

                        let nonce_vec = B64.decode(parts[1]).expect("Нонс");
                        let mut nonce_bytes = [0u8; 12];
                        nonce_bytes.copy_from_slice(&nonce_vec);
                        let ciphertext = B64.decode(parts[2]).expect("Данные");

                        match crypto::decrypt(&ciphertext, &final_key, &nonce_bytes) {
                            Ok(p) => println!("\n[РАСШИФРОВАНО]: {}", String::from_utf8_lossy(&p)),
                            Err(_) => println!("\n[ОШИБКА]: Не подошел ключ."),
                        }
                    }
                }
            },

            "4" => {
                // СМЕНА ПАРОЛЯ
                let new_p = ui::get_input("Введите новый пароль: ");
                if auth::change_password(&new_p).is_ok() {
                    // Перезаписываем сейф НОВЫМ паролем
                    vault.save(&new_p).expect("Ошибка перешифровки хранилища");
                    master_pass = new_p; // Обновляем в памяти
                    println!("Пароль изменен и хранилище обновлено!");
                }
            },

                        "5" => {
                // Выводим текст из нашего нового модуля
                println!("{}", about::APP_INFO);
                ui::get_input("Нажмите Enter, чтобы вернуться...");
            },


            "0" => {
                vault.save(&master_pass).expect("Ошибка сохранения");
                println!("Данные сохранены. Выход.");
                break;
            },
            _ => println!("Выберите 1, 2, 3, 4 или 0."),
        }
    }
}
