use chacha20poly1305::{
    aead::{Aead, KeyInit}, // Трейты (интерфейсы) для шифрования
    ChaCha20Poly1305,      // Сам алгоритм
    Nonce                  // Одноразовый номер для каждого сообщения
};
use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use zeroize::Zeroize;      // Авто-затирание памяти

// Обертка для ключа, чтобы он гарантированно стирался из ОЗУ при выходе из функции
#[derive(Zeroize)]
#[zeroize(drop)] // Затереть при уничтожении объекта
pub struct SecureKey(pub [u8; 32]);

/// Функция создания ключа из пароля и соли
pub fn derive_key(password: &str, salt: &SaltString) -> SecureKey {
    let argon2 = Argon2::default(); // Настройки по умолчанию (безопасные)
    
    // Хешируем пароль. На выходе получаем сложную структуру данных
    let hash = argon2
        .hash_password(password.as_bytes(), salt)
        .expect("Ошибка при создании хеша");

    let mut key_bytes = [0u8; 32];
    // Копируем результат хеширования в наш массив байтов
    key_bytes.copy_from_slice(&hash.hash.unwrap().as_bytes()[..32]);
    
    SecureKey(key_bytes)
}

/// Функция шифрования
pub fn encrypt(data: &[u8], key: &SecureKey, nonce_vec: &[u8; 12]) -> Vec<u8> {
    // Инициализируем шифр нашим 256-битным ключом
    let cipher = ChaCha20Poly1305::new((&key.0).into());
    // Превращаем массив байтов в формат Nonce
    let nonce = Nonce::from_slice(nonce_vec);
    
    // Шифруем данные. Если что-то пойдет не так — программа запаникует
    cipher.encrypt(nonce, data).expect("Ошибка шифрования")
}

/// Функция дешифровки
pub fn decrypt(ciphertext: &[u8], key: &SecureKey, nonce_vec: &[u8; 12]) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new((&key.0).into());
    let nonce = Nonce::from_slice(nonce_vec);

    // Пытаемся расшифровать. Если пароль неверный — вернем ошибку (Err)
    cipher.decrypt(nonce, ciphertext).map_err(|_| "Неверный пароль или данные повреждены".to_string())
}
