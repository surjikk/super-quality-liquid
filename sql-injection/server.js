const express = require('express');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static('public'));

// Инициализация Supabase
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// НЕПРАВИЛЬНО - уязвимый endpoint (для демонстрации)
app.post('/vulnerable-login', async (req, res) => {
  const { email, password } = req.body;
  
  // ⚠️ ОПАСНО: Прямая подстановка в SQL (уязвимо к инъекциям)
  const { data, error } = await supabase
    .from('users')
    .select('*')
    .eq('email', email)
    .eq('password', password) // В реальности пароли должны хешироваться!
    .single();

  if (error || !data) {
    return res.status(401).json({ error: 'Неверные данные' });
  }

  res.json({ message: 'Успешный вход', user: data });
});

// ПРАВИЛЬНО - защищенный endpoint
app.post('/secure-login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email и пароль обязательны' });
    }

    // ✅ БЕЗОПАСНО: Supabase использует параметризованные запросы
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !user) {
      return res.status(401).json({ error: 'Пользователь не найден' });
    }

    // ✅ БЕЗОПАСНО: Проверка пароля на сервере
    const isValidPassword = await verifyPassword(password, user.password_hash);
    
    if (!isValidPassword) {
      return res.status(401).json({ error: 'Неверный пароль' });
    }

    res.json({ 
      message: 'Успешный вход',
      user: { id: user.id, email: user.email, name: user.name }
    });

  } catch (error) {
    console.error('Ошибка входа:', error);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// ПРАВИЛЬНО - защищенная регистрация
app.post('/secure-register', async (req, res) => {
  try {
    const { email, password, name } = req.body;

    if (!email || !password || !name) {
      return res.status(400).json({ error: 'Все поля обязательны' });
    }

    // Проверяем существование пользователя
    const { data: existingUser } = await supabase
      .from('users')
      .select('id')
      .eq('email', email)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: 'Пользователь уже существует' });
    }

    // ✅ БЕЗОПАСНО: Хешируем пароль перед сохранением
    const passwordHash = await hashPassword(password);

    // ✅ БЕЗОПАСНО: Параметризованный запрос
    const { data: user, error } = await supabase
      .from('users')
      .insert([
        {
          email: email,
          password_hash: passwordHash,
          name: name,
          created_at: new Date().toISOString()
        }
      ])
      .select()
      .single();

    if (error) {
      throw error;
    }

    res.status(201).json({ 
      message: 'Пользователь создан',
      user: { id: user.id, email: user.email, name: user.name }
    });

  } catch (error) {
    console.error('Ошибка регистрации:', error);
    res.status(500).json({ error: 'Ошибка при создании пользователя' });
  }
});

// Функции для работы с паролями
async function hashPassword(password) {
  // В реальном приложении используйте bcrypt
  const encoder = new TextEncoder();
  const data = encoder.encode(password + process.env.PEPPER);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

async function verifyPassword(password, hash) {
  const testHash = await hashPassword(password);
  return testHash === hash;
}

app.listen(PORT, () => {
  console.log(`Сервер запущен на порту ${PORT}`);
});