use std::io::{self, Write};
use crate::storage::ContactsVault;

pub fn print_menu() {
    println!("\n========= ГЛАВНОЕ МЕНЮ =========");
    println!("1. Контакты");
    println!("2. Написать сообщение");
    println!("3. Расшифровать входящее");
    println!("4. Смена пароля");
    println!("5. О программе"); // НОВЫЙ ПУНКТ
    println!("0. Закрыть программу");
    print!("> ");
    io::stdout().flush().unwrap();
}


pub fn get_input(prompt: &str) -> String {
    print!("{}", prompt);
    io::stdout().flush().unwrap();
    let mut buffer = String::new();
    io::stdin().read_line(&mut buffer).unwrap();
    buffer.trim().to_string()
}

pub fn select_from_vault(vault: &ContactsVault) -> Option<(String, String)> {
    let names: Vec<String> = vault.entries.keys().cloned().collect();
    if names.is_empty() {
        println!("(список пуст)");
        return None;
    }

    for (i, name) in names.iter().enumerate() {
        println!("{}. {}", i + 1, name);
    }

    let choice = get_input("Выберите номер или введите имя: ");
    
    if let Ok(idx) = choice.parse::<usize>() {
        if idx > 0 && idx <= names.len() {
            let name = names[idx - 1].clone();
            let key = vault.entries[&name].clone();
            return Some((name, key));
        }
    } else if let Some(key) = vault.entries.get(&choice) {
        return Some((choice, key.clone()));
    }
    None
}
