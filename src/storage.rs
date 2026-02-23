//Этот модуль отвечает за то, чтобы превратить список контактов в зашифрованную "кашу" на диске и наоборот. 

use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use std::fs;
use crate::crypto::{self};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::{RngCore, thread_rng};
use argon2::password_hash::SaltString;

// Структура нашего "блокнота"
#[derive(Serialize, Deserialize, Default)]
pub struct ContactsVault {
    // Имя друга -> Его симметричный ключ (Base64)
    pub entries: HashMap<String, String>,
}

pub const STORAGE_FILE: &str = "vault.enc";

impl ContactsVault {
    /// Сохранить зашифрованное хранилище на диск
    pub fn save(&self, master_password: &str) -> Result<(), String> {
        // 1. Превращаем список контактов в JSON-строку
        let json_data = serde_json::to_string(self).map_err(|e| e.to_string())?;
        
        // 2. Генерируем новые соль и нонс для шифрования самого файла
        let mut salt_bytes = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        thread_rng().fill_bytes(&mut salt_bytes);
        thread_rng().fill_bytes(&mut nonce_bytes);
        let salt = SaltString::encode_b64(&salt_bytes).unwrap();

        // 3. Шифруем JSON данные мастер-паролем
        let key = crypto::derive_key(master_password, &salt);
        let ciphertext = crypto::encrypt(json_data.as_bytes(), &key, &nonce_bytes);

        // 4. Упаковываем в формат SALT:NONCE:DATA
        let file_content = format!("{}:{}:{}", 
            salt.as_str(), 
            B64.encode(nonce_bytes), 
            B64.encode(ciphertext)
        );

        fs::write(STORAGE_FILE, file_content).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Загрузить и расшифровать хранилище с диска
    pub fn load(master_password: &str) -> Result<Self, String> {
        if !std::path::Path::new(STORAGE_FILE).exists() {
            return Ok(ContactsVault::default());
        }

        let content = fs::read_to_string(STORAGE_FILE).map_err(|e| e.to_string())?;
        let parts: Vec<&str> = content.split(':').collect();
        if parts.len() != 3 { return Err("Файл поврежден".into()); }

        let salt = SaltString::from_b64(parts[0]).map_err(|_| "Ошибка соли")?;
        let nonce_vec = B64.decode(parts[1]).map_err(|_| "Ошибка нонса")?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&nonce_vec);
        let ciphertext = B64.decode(parts[2]).map_err(|_| "Ошибка данных")?;

        let key = crypto::derive_key(master_password, &salt);
        let plaintext = crypto::decrypt(&ciphertext, &key, &nonce_bytes)?;
        
        let vault: ContactsVault = serde_json::from_slice(&plaintext).map_err(|e| e.to_string())?;
        Ok(vault)
    }
}
