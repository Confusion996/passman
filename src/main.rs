use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use arboard::Clipboard;
use argon2::Argon2;
use crossterm::{
    event::{self, Event, KeyCode},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    ExecutableCommand,
};
use rand::RngCore;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph},
    Terminal,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::PathBuf,
};

#[derive(Serialize, Deserialize, Clone)]
struct PasswordEntry {
    service: String,
    username: String,
    password: String,
}

#[derive(Serialize, Deserialize)]
struct EncryptedVault {
    salt: [u8; 16],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

enum InputMode {
    Normal,
    AddingService,
    AddingUsername,
    AddingPassword,
}

struct App {
    entries: Vec<PasswordEntry>,
    list_state: ListState,
    input_mode: InputMode,
    input_service: String,
    input_username: String,
    input_password: String,
    master_key: [u8; 32],
    status_msg: String,
}

impl App {
    fn new(master_key: [u8; 32], entries: Vec<PasswordEntry>) -> Self {
        let mut list_state = ListState::default();
        if !entries.is_empty() {
            list_state.select(Some(0));
        }
        Self {
            entries,
            list_state,
            input_mode: InputMode::Normal,
            input_service: String::new(),
            input_username: String::new(),
            input_password: String::new(),
            master_key,
            status_msg: String::from("q: Quit | a: Add | c: Copy Pass | d: Delete"),
        }
    }

    fn next(&mut self) {
        if self.entries.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => (i + 1) % self.entries.len(),
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn previous(&mut self) {
        if self.entries.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => if i == 0 { self.entries.len() - 1 } else { i - 1 },
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn add_entry(&mut self) {
        if !self.input_service.is_empty() && !self.input_password.is_empty() {
            self.entries.push(PasswordEntry {
                service: self.input_service.clone(),
                username: self.input_username.clone(),
                password: self.input_password.clone(),
            });
            self.save_vault();
            self.list_state.select(Some(self.entries.len() - 1));
            self.status_msg = String::from("Entry added and saved successfully!");
        }
        self.input_service.clear();
        self.input_username.clear();
        self.input_password.clear();
        self.input_mode = InputMode::Normal;
    }

    fn delete_selected(&mut self) {
        if let Some(i) = self.list_state.selected() {
            if !self.entries.is_empty() {
                self.entries.remove(i);
                self.save_vault();
                if self.entries.is_empty() {
                    self.list_state.select(None);
                } else if i >= self.entries.len() {
                    self.list_state.select(Some(self.entries.len() - 1));
                }
                self.status_msg = String::from("Entry deleted!");
            }
        }
    }

    fn copy_password(&mut self) {
        if let Some(i) = self.list_state.selected() {
            if let Some(entry) = self.entries.get(i) {
                if let Ok(mut clipboard) = Clipboard::new() {
                    if clipboard.set_text(&entry.password).is_ok() {
                        self.status_msg = format!("Password for '{}' copied to clipboard!", entry.service);
                        return;
                    }
                }
                self.status_msg = String::from("Failed to access clipboard!");
            }
        }
    }

    fn save_vault(&self) {
        let _ = save_vault(&self.entries, &self.master_key);
    }
}

// --- Vault Cryptography & File I/O ---

fn get_vault_path() -> PathBuf {
    let mut path = dirs_next::data_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push("passman");
    fs::create_dir_all(&path).ok();
    path.push("vault.json");
    path
}

fn derive_key(master_password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(master_password.as_bytes(), salt, &mut key)
        .expect("Failed to derive key");
    key
}

fn save_vault(entries: &[PasswordEntry], key: &[u8; 32]) -> io::Result<()> {
    let plaintext = serde_json::to_vec(entries)?;
    let cipher = Aes256Gcm::new(key.into());

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher.encrypt(nonce, plaintext.as_slice()).expect("Encryption error");

    let mut salt = [0u8; 16];
    // In production, retain or store the salt along with the file
    rand::thread_rng().fill_bytes(&mut salt);

    let vault = EncryptedVault {
        salt,
        nonce: nonce_bytes,
        ciphertext,
    };

    let serialized = serde_json::to_string_pretty(&vault)?;
    let path = get_vault_path();
    let mut file = File::create(path)?;
    file.write_all(serialized.as_bytes())?;
    Ok(())
}

fn load_vault(master_password: &str) -> Option<([u8; 32], Vec<PasswordEntry>)> {
    let path = get_vault_path();
    if !path.exists() {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_key(master_password, &salt);
        save_vault(&[], &key).ok()?;
        return Some((key, vec![]));
    }

    let mut file = File::open(path).ok()?;
    let mut contents = String::new();
    file.read_to_string(&mut contents).ok()?;

    let vault: EncryptedVault = serde_json::from_str(&contents).ok()?;
    let key = derive_key(master_password, &vault.salt);
    let cipher = Aes256Gcm::new(&key.into());
    let nonce = Nonce::from_slice(&vault.nonce);

    let plaintext = cipher.decrypt(nonce, vault.ciphertext.as_slice()).ok()?;
    let entries: Vec<PasswordEntry> = serde_json::from_slice(&plaintext).ok()?;

    Some((key, entries))
}

// --- Main Application Loop ---

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("--- Passman: Arch Linux Password Manager ---");
    print!("Enter Master Password: ");
    io::stdout().flush()?;

    let mut master_password = String::new();
    io::stdin().read_line(&mut master_password)?;
    let master_password = master_password.trim();

    if master_password.is_empty() {
        println!("Master password cannot be empty!");
        return Ok(());
    }

    let (master_key, entries) = match load_vault(master_password) {
        Some(data) => data,
        None => {
            println!("Invalid password or corrupted vault file.");
            return Ok(());
        }
    };

    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;

    let mut app = App::new(master_key, entries);

    loop {
        terminal.draw(|f| ui(f, &mut app))?;

        if event::poll(std::time::Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                match app.input_mode {
                    InputMode::Normal => match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Down | KeyCode::Char('j') => app.next(),
                        KeyCode::Up | KeyCode::Char('k') => app.previous(),
                        KeyCode::Char('a') => app.input_mode = InputMode::AddingService,
                        KeyCode::Char('c') => app.copy_password(),
                        KeyCode::Char('d') => app.delete_selected(),
                        _ => {}
                    },
                    InputMode::AddingService => match key.code {
                        KeyCode::Enter => app.input_mode = InputMode::AddingUsername,
                        KeyCode::Char(c) => app.input_service.push(c),
                        KeyCode::Backspace => { app.input_service.pop(); }
                        KeyCode::Esc => app.input_mode = InputMode::Normal,
                        _ => {}
                    },
                    InputMode::AddingUsername => match key.code {
                        KeyCode::Enter => app.input_mode = InputMode::AddingPassword,
                        KeyCode::Char(c) => app.input_username.push(c),
                        KeyCode::Backspace => { app.input_username.pop(); }
                        KeyCode::Esc => app.input_mode = InputMode::Normal,
                        _ => {}
                    },
                    InputMode::AddingPassword => match key.code {
                        KeyCode::Enter => app.add_entry(),
                        KeyCode::Char(c) => app.input_password.push(c),
                        KeyCode::Backspace => { app.input_password.pop(); }
                        KeyCode::Esc => app.input_mode = InputMode::Normal,
                        _ => {}
                    },
                }
            }
        }
    }

    disable_raw_mode()?;
    io::stdout().execute(LeaveAlternateScreen)?;
    Ok(())
}

// --- TUI Rendering Function ---

fn ui(f: &mut ratatui::Frame, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(f.size());

    // Title
    let title = Paragraph::new(" Passman - TUI Password Vault")
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(title, chunks[0]);

    // Main Body Layout
    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(chunks[1]);

    // Left Panel: Services List
    let items: Vec<ListItem> = app
        .entries
        .iter()
        .map(|e| ListItem::new(e.service.as_str()))
        .collect();

    let list = List::new(items)
        .block(Block::default().title(" Services ").borders(Borders::ALL))
        .highlight_style(
            Style::default()
                .bg(Color::Cyan)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    f.render_stateful_widget(list, body_chunks[0], &mut app.list_state);

    // Right Panel: Details
    let details_text = if let Some(i) = app.list_state.selected() {
        if let Some(entry) = app.entries.get(i) {
            format!(
                "\n  Service:  {}\n  Username: {}\n  Password: ****",
                entry.service, entry.username
            )
        } else {
            String::from("\n  No entry selected.")
        }
    } else {
        String::from("\n  No entries found. Press 'a' to add one.")
    };

    let details = Paragraph::new(details_text)
        .block(Block::default().title(" Entry Details ").borders(Borders::ALL));
    f.render_widget(details, body_chunks[1]);

    // Bottom Status Bar
    let status = Paragraph::new(app.status_msg.as_str())
        .style(Style::default().fg(Color::Yellow))
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(status, chunks[2]);

    // Popup Modal for Adding Entries
    if matches!(
        app.input_mode,
        InputMode::AddingService | InputMode::AddingUsername | InputMode::AddingPassword
    ) {
        let area = centered_rect(60, 40, f.size());
        f.render_widget(Clear, area);

        let (field_name, current_val) = match app.input_mode {
            InputMode::AddingService => ("Service Name", &app.input_service),
            InputMode::AddingUsername => ("Username/Email", &app.input_username),
            InputMode::AddingPassword => ("Password", &app.input_password),
            _ => ("", &String::new()),
        };

        let modal_text = format!("\n  Enter {}:\n  {}", field_name, current_val);
        let input_box = Paragraph::new(modal_text).block(
            Block::default()
                .title(" Add New Password (ESC to Cancel / Enter to Confirm) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        );
        f.render_widget(input_box, area);
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}