use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use std::fs;
use std::path::Path;
use rand::thread_rng;
use rand::RngCore;

pub const AUTH_FILE: &str = "shadow.enc"; // Файл, где лежит захешированный пароль

/// Проверка введенного пароля
pub fn check_password(input: &str) -> bool {
    // 1. Если файла нет — это первый запуск. Пускаем по "1234".
    if !Path::new(AUTH_FILE).exists() {
        return input == "1234";
    }

    // 2. Читаем сохраненную хеш-строку из файла
    let stored_hash_str = match fs::read_to_string(AUTH_FILE) {
        Ok(s) => s,
        Err(_) => return false,
    };

    // 3. Парсим строку в структуру PasswordHash
    let parsed_hash = match PasswordHash::new(&stored_hash_str) {
        Ok(h) => h,
        Err(_) => return false,
    };

    // 4. Сравниваем введенный пароль с хешем
    // Argon2 сам извлечет соль из хеш-строки и проверит совпадение
    Argon2::default()
        .verify_password(input.as_bytes(), &parsed_hash)
        .is_ok()
}

/// Создание нового хеша и сохранение его в файл (Смена пароля)
pub fn change_password(new_pass: &str) -> Result<(), String> {
    if new_pass.len() < 4 {
        return Err("Пароль слишком короткий (минимум 4 символа)".into());
    }

    // 1. Генерируем случайную соль для хеширования пароля
    let mut salt_bytes = [0u8; 16];
    thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).unwrap();

    // 2. Хешируем новый пароль с помощью Argon2id
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(new_pass.as_bytes(), &salt)
        .map_err(|e| format!("Ошибка хеширования: {}", e))?
        .to_string();

    // 3. Записываем готовую хеш-строку в файл
    fs::write(AUTH_FILE, password_hash).map_err(|e| e.to_string())?;
    
    Ok(())
}
