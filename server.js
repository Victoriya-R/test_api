const express = require('express');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const { faker } = require('@faker-js/faker');
const app = express();
// Логирование всех запросов
app.use((req, res, next) => {
    logger.info(`Request: ${req.method} ${req.url}`);
    next();
});

const PORT = 3000;
const cors = require('cors');
const bcrypt = require('bcrypt');
const SECRET_KEY = 'your_secret_key';

const winston = require('winston');

// Конфигурация логирования
const logger = winston.createLogger({
    level: 'info', // Уровень логирования (info, warn, error, debug)
    format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.printf(({ timestamp, level, message }) => {
            return `${timestamp} [${level}] : ${message}`;
        })
    ),
    transports: [
        // Логирование в файл
        new winston.transports.File({ filename: 'server-error.log', level: 'error' }),
        new winston.transports.File({ filename: 'server-combined.log' }),
    ],
});

// Логирование в консоль (только для уровня 'info' и выше)
if (process.env.NODE_ENV !== 'production') {
    logger.add(new winston.transports.Console({
        format: winston.format.simple(),
    }));
}

// Разрешаем запросы с любых источников (можно настроить под конкретный источник)
app.use(cors());
app.use(express.json({ limit: '50mb' })); // Увеличиваем лимит до 50MB
app.use(express.urlencoded({ limit: '50mb', extended: true })); // Для form-data

const db = new sqlite3.Database('database.db');

/**
 * @swagger
 * /auth/register:
 *   post:
 *     summary: Регистрация нового пользователя
 *     description: Регистрация нового пользователя с хешированием пароля и указанием роли
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *               password:
 *                 type: string
 *               role:
 *                 type: string
 *                 enum: [admin, user]
 *     responses:
 *       201:
 *         description: Пользователь успешно зарегистрирован
 *       400:
 *         description: Ошибка валидации данных (не указаны необходимые поля)
 *       500:
 *         description: Ошибка при хешировании пароля или сохранении в базе данных
 */
// Логика для регистрации пользователя
app.post('/auth/register', (req, res) => {
    const { name, password, role } = req.body;

    if (!name || !password || !role) {
        logger.error(`Error: Missing required fields during registration (name: ${name}, role: ${role})`);
        return res.status(400).json({ error: 'Необходимо указать имя пользователя, пароль и роль' });
    }

    logger.info(`Регистрация пользователя: ${name}, роль: ${role}`);

    // Генерация соли и хеширование пароля
    bcrypt.hash(password, 10, (err, hashedPassword) => {
        if (err) {
            logger.error(`Error: Password hashing failed for user ${name}. Error: ${err.message}`);
            return res.status(500).json({ error: "Ошибка при хешировании пароля" });
        }

        logger.info("Пароль хеширован успешно");

        // Сохраняем пользователя в базе данных с хешированным паролем
       const query = "INSERT INTO users (name, city_id, password, role) VALUES (?, ?, ?, ?)";
        db.run(query, [name, hashedPassword, role], function(err) {
            if (err) {
                logger.error(`Error: Failed to save user. ${err.message}`);
                return res.status(500).json({ error: "Ошибка при сохранении пользователя" });
            }
            logger.info(`Пользователь успешно зарегистрирован, ID: ${this.lastID}`);
            res.status(201).json({ message: "Пользователь зарегистрирован" });
        });
    });
});


/**
 * @swagger
 * /auth/token:
 *   post:
 *     summary: Логин пользователя
 *     description: Получение токена при успешном логине пользователя (проверка пароля)
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *               password:
 *                 type: string
 *     responses:
 *       200:
 *         description: Успешная авторизация, токен получен
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 token:
 *                   type: string
 *       400:
 *         description: Ошибка при отправке данных (не указаны имя или пароль)
 *       401:
 *         description: Неверный пароль
 *       404:
 *         description: Пользователь не найден
 *       500:
 *         description: Ошибка при проверке пароля
 */
// Логика для логина пользователя и генерации токена
app.post('/auth/token', (req, res) => {
    const { name, password } = req.body;

    // Проверка на отсутствие имени или пароля
    if (!name || !password) {
        logger.error(`Error: Missing name or password for login (name: ${name})`);
        return res.status(400).json({ error: 'Необходимо указать имя пользователя и пароль' });
    }

    // Логируем запрос на получение пользователя
    logger.info(`Request: Attempt to log in with username: ${name}`);

    // Получаем пользователя из базы данных
    db.get(`
    SELECT users.*, cities.name AS city_name
    FROM users
    JOIN cities ON users.city_id = cities.id
    WHERE users.name = ?
`, [name], (err, row) => {
        if (err) {
            logger.error(`Error: Error occurred while checking user (name: ${name}). Error: ${err.message}`);
            return res.status(500).json({ error: "Ошибка при проверке пользователя" });
        }
        if (!row) {
            logger.warn(`Warning: User not found (name: ${name})`);
            return res.status(404).json({ error: "Пользователь не найден" });
        }

        // Сравниваем хеш пароля с введенным паролем
        bcrypt.compare(password, row.password, (err, isMatch) => {
            if (err) {
                logger.error(`Error: Error occurred while comparing passwords for user ${name}. Error: ${err.message}`);
                return res.status(500).json({ error: "Ошибка при проверке пароля" });
            }
            if (!isMatch) {
                logger.error(`Error: Incorrect password for user ${name}`);
                return res.status(401).json({ error: "Неверный пароль" });
            }

            // Логируем успешный вход
            logger.info(`User ${name} successfully logged in`);

            // Если пароль правильный, генерируем токен
            const token = jwt.sign({ id: row.id, role: row.role }, SECRET_KEY, { expiresIn: '1h' });

            // Отправляем токен пользователю
            res.json({ token });
        });
    });
})

db.serialize(() => {
    // Создаем таблицу cities
    db.run("CREATE TABLE IF NOT EXISTS cities (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, country TEXT NOT NULL)");

    // Создаем таблицу users (с добавлением столбца city_id)
    db.run("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, city_id INTEGER, phone TEXT, email TEXT, registration_date TEXT, balance INTEGER, FOREIGN KEY (city_id) REFERENCES cities(id))");

    // Создаем таблицу orders
    db.run("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, amount INTEGER, date TEXT, payment_method TEXT, status TEXT, FOREIGN KEY (user_id) REFERENCES users(id))");

    // Включаем поддержку внешних ключей
    db.run("PRAGMA foreign_keys = ON;");

    // Проверяем, сколько пользователей уже есть
    db.get("SELECT COUNT(*) as count FROM users", (err, row) => {
        if (err) {
            console.error("Database error:", err);
            return;
        }

        let existingUsers = row ? row.count : 0;

        // Если пользователей меньше 20, добавляем новых
        if (existingUsers < 20) {
            let stmt = db.prepare("INSERT INTO users (name, city_id, phone, email, registration_date, balance) VALUES (?, ?, ?, ?, ?, ?)");
            for (let i = 0; i < (20 - existingUsers); i++) {
                // Для примера, добавляем случайный city_id
                const cityId = Math.floor(Math.random() * 5) + 1; // Пример для случайных городов от 1 до 5
                stmt.run(
                    faker.person.fullName(),
                    cityId,  // Используем случайный city_id
                    faker.phone.number(),
                    faker.internet.email(),
                    faker.date.past().toISOString().split('T')[0],
                    faker.number.int({ min: 1000, max: 50000 })
                );
            }
            stmt.finalize();
        }
    });
});




// Middleware для проверки токена
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        logger.error('Error: Access denied, token missing');
        return res.status(401).json({ error: "Access denied, token missing" });
    }

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) {
            logger.error(`Error: Invalid token. ${err.message}`);
            return res.status(403).json({ error: "Invalid token" });
        }

        // Логируем успешную проверку токена
        logger.info(`Token valid for user: ${user.id} (${user.role})`);

        req.user = user;
        next();
    });
}

// Middleware для проверки роли "admin"
function authorizeAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        logger.error(`Error: Access denied for non-admin user: ${req.user.id} (${req.user.role})`);
        return res.status(403).json({ error: "Access denied. Admins only." });
    }

    // Логируем успешную авторизацию для админа
    logger.info(`Admin access granted for user: ${req.user.id}`);
    next();
}

const swaggerJsdoc = require("swagger-jsdoc");
const swaggerUi = require("swagger-ui-express");

const swaggerOptions = {
    definition: {
        openapi: "3.0.0",
        info: {
            title: "API Тестового Бэкенда",
            version: "1.0.0",
            description: "Документация для API тестового бэкенда http://localhost:3000/swagger.json",
        },
        servers: [
            {
                url: "http://localhost:3000",
                description: "Локальный сервер",
            },
        ],
        components: {
            securitySchemes: {
                bearerAuth: {
                    type: "http",
                    scheme: "bearer",
                    bearerFormat: "JWT",
                },
            },
            schemas: {
                UserRole: {  // 👈 Описание ролей (admin, user)
                    type: "string",
                    enum: ["admin", "user"],
                    example: "admin"
                }
            }
        },
        security: [{ bearerAuth: [] }], // 👈 Это включит авторизацию по токену
    },
    apis: ["./server.js"],
};

// Генерация документации Swagger
const swaggerSpec = swaggerJsdoc(swaggerOptions);

// Логируем успешную генерацию спецификации Swagger
logger.info('Swagger specification generated successfully');

// Логируем спецификацию Swagger для отладки
logger.debug('Swagger Spec:', swaggerSpec);

// Отправка спецификации Swagger по запросу
app.get("/swagger.json", (req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.send(swaggerSpec);
    logger.info('Swagger specification served at /swagger.json');
});

// Подключаем Swagger UI
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(swaggerSpec));

// Логируем успешный запуск Swagger UI
logger.info("Swagger UI available at: http://localhost:3000/api-docs");
/**
 * @swagger
 * /auth/token:
 *   post:
 *     summary: Получить токен аутентификации
 *     description: Возвращает JWT-токен для пользователя или администратора.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               role:
 *                 type: string
 *                 enum: [admin, user]
 *                 example: "admin"
 *     responses:
 *       200:
 *         description: Успешный ответ
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 token:
 *                   type: string
 *                   example: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
 */

app.post('/auth/token', (req, res) => {
    const { role } = req.body; // Получаем роль из запроса

    // Проверка роли
    if (!role || (role !== "admin" && role !== "user")) {
        logger.error(`Error: Invalid role provided - ${role}`);
        return res.status(400).json({ error: "Invalid role. Use 'admin' or 'user'" });
    }

    // Логируем попытку генерации токена для пользователя с указанной ролью
    logger.info(`Request: Generating token for user with role: ${role}`);

    // Генерация токена
    const token = jwt.sign({ user: "test_user", role }, SECRET_KEY, { expiresIn: '30m' });

    // Логируем успешную генерацию токена
    logger.info(`Token generated successfully for role: ${role}`);

    // Отправляем токен пользователю
    res.json({ token });
});

/**
 * @swagger
 * /users/{id}:
 *   delete:
 *     summary: Удалить пользователя (только администратор)
 *     description: Удаляет пользователя по ID (требуется авторизация администратора).
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя для удаления
 *         schema:
 *           type: integer
 *     responses:
 *       200:
 *         description: Пользователь успешно удалён
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 message:
 *                   type: string
 *                   example: User deleted successfully
 *       403:
 *         description: Доступ запрещён (если не администратор)
 */


// Новая роль для удаления
app.delete('/users/:id', authenticateToken, authorizeAdmin, (req, res) => {
    const userId = req.params.id; // Получаем ID пользователя из запроса

    // Логируем запрос на удаление пользователя
    logger.info(`Request: Admin is attempting to delete user with ID: ${userId}`);

    db.run("DELETE FROM users WHERE id = ?", [userId], function(err) {
        if (err) {
            logger.error(`Error: Failed to delete user with ID: ${userId}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное удаление
        logger.info(`Success: User with ID: ${userId} deleted successfully`);

        res.json({ message: "User deleted successfully" });
    });
});
/**
 * @swagger
 * /cities:
 *   post:
 *     summary: Добавить новый город
 *     description: Добавляет новый город в таблицу cities.
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *                 example: "Москва"
 *               country:
 *                 type: string
 *                 example: "Россия"
 *     responses:
 *       201:
 *         description: Город успешно добавлен
 *       400:
 *         description: Ошибка в запросе (не указаны обязательные поля)
 *       500:
 *         description: Ошибка сервера
 */
app.post('/cities', authenticateToken, (req, res) => {
    const { name, country } = req.body;

    // Логируем запрос на создание города
    logger.info(`Request: Attempting to create city with name: ${name}, country: ${country}`);

    if (!name || !country) {
        logger.error(`Error: Missing required fields 'name' or 'country' (name: ${name}, country: ${country})`);
        return res.status(400).json({ error: "Both 'name' and 'country' are required" });
    }

    db.run("INSERT INTO cities (name, country) VALUES (?, ?)", [name, country], function(err) {
        if (err) {
            logger.error(`Error: Failed to create city. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное создание города
        logger.info(`Success: City created with ID: ${this.lastID}, name: ${name}, country: ${country}`);

        res.json({ id: this.lastID, name, country });
    });
});
/**
 * @swagger
 * /users/{id}/city:
 *   put:
 *     summary: Обновить город пользователя
 *     description: Обновляет город пользователя по его ID.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя
 *         schema:
 *           type: integer
 *           example: 5
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               city_id:
 *                 type: integer
 *                 example: 1
 *     responses:
 *       200:
 *         description: Город пользователя успешно обновлен
 *       400:
 *         description: Ошибка в запросе (не указан ID города)
 *       500:
 *         description: Ошибка сервера
 */
app.put('/users/:id/city', authenticateToken, (req, res) => {
    const { city_id } = req.body;

    // Логируем запрос на обновление города
    logger.info(`Request: Attempting to update city for user ID: ${req.params.id} with city ID: ${city_id}`);

    if (!city_id) {
        logger.error(`Error: Missing city_id in request for user ID: ${req.params.id}`);
        return res.status(400).json({ error: "City ID is required" });
    }

    db.run("UPDATE users SET city_id = ? WHERE id = ?", [city_id, req.params.id], function(err) {
        if (err) {
            logger.error(`Error: Failed to update city for user ID: ${req.params.id}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное обновление города
        logger.info(`Success: User ID: ${req.params.id} city updated successfully to city ID: ${city_id}`);

        res.json({ message: "User city updated successfully" });
    });
});
/**
 * @swagger
 * /users:
 *   get:
 *     summary: Получить список пользователей
 *     description: Возвращает массив пользователей (требуется авторизация).
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Успешный ответ
 *         content:
 *           application/json:
 *             schema:
 *               type: array
 *               items:
 *                 type: object
 *                 properties:
 *                   id:
 *                     type: integer
 *                     example: 1
 *                   name:
 *                     type: string
 *                     example: Иван Иванов
 *                   city:
 *                     type: string
 *                     example: Москва
 *                   phone:
 *                     type: string
 *                     example: +7 900 123 4567
 *                   email:
 *                     type: string
 *                     example: ivan@example.com
 *                   registration_date:
 *                     type: string
 *                     example: 2024-02-20
 *                   balance:
 *                     type: integer
 *                     example: 10000
 */

// Получение списка пользователей
app.get('/users', authenticateToken, (req, res) => {
    logger.info('Request: Fetching list of users');

    db.all(`
    SELECT users.id, users.name, cities.name AS city, users.phone, users.email, users.registration_date, users.balance
    FROM users
    JOIN cities ON users.city_id = cities.id
`, [], (err, rows) => {
        if (err) {
            logger.error(`Error: Failed to fetch users. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем количество полученных пользователей (если их есть)
        if (rows.length > 0) {
            logger.info(`Success: Fetched ${rows.length} users`);
        } else {
            logger.warn('No users found in the database');
        }

        res.json(rows);
    });
});


/**
 * @swagger
 * /users/{id}/orders:
 *   get:
 *     summary: Получить заказы пользователя
 *     description: Возвращает список заказов пользователя по его ID (требуется авторизация).
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя, заказы которого нужно получить
 *         schema:
 *           type: integer
 *     responses:
 *       200:
 *         description: Успешный ответ
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 orders:
 *                   type: array
 *                   items:
 *                     type: object
 *                     properties:
 *                       id:
 *                         type: integer
 *                         example: 1
 *                       item:
 *                         type: string
 *                         example: "Игровой ноутбук ASUS"
 *                       amount:
 *                         type: integer
 *                         example: 120000
 *                       date:
 *                         type: string
 *                         example: "2024-02-25"
 *                       payment_method:
 *                         type: string
 *                         example: "Карта"
 *                       status:
 *                         type: string
 *                         example: "Оплачен"
 */

// Получение заказов пользователя
app.get('/users/:id/orders', authenticateToken, (req, res) => {
    const userId = req.params.id;

    // Логируем запрос на получение заказов
    logger.info(`Request: Fetching orders for user with ID: ${userId}`);

    db.all("SELECT id, item, amount, date, payment_method, status FROM orders WHERE user_id = ?", [userId], (err, rows) => {
        if (err) {
            logger.error(`Error: Failed to fetch orders for user ID: ${userId}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем количество заказов, если они есть
        if (rows.length > 0) {
            logger.info(`Success: Fetched ${rows.length} orders for user ID: ${userId}`);
        } else {
            logger.warn(`Warning: No orders found for user ID: ${userId}`);
        }

        res.json({ orders: rows });
    });
});

/**
 * @swagger
 * /users:
 *   post:
 *     summary: Создать нового пользователя
 *     description: Добавляет пользователя в базу данных (требуется авторизация).
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *                 example: Алексей Петров
 *               city:
 *                 type: string
 *                 example: Санкт-Петербург
 *               phone:
 *                 type: string
 *                 example: +7 911 555 7777
 *               email:
 *                 type: string
 *                 example: alex@example.com
 *               registration_date:
 *                 type: string
 *                 example: 2024-02-25
 *               balance:
 *                 type: integer
 *                 example: 15000
 *     responses:
 *       200:
 *         description: Пользователь успешно создан
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 id:
 *                   type: integer
 *                   example: 21
 *                 name:
 *                   type: string
 *                   example: Алексей Петров
 */
app.post('/users', authenticateToken, (req, res) => {
    const { name, city, phone, email, registration_date, balance } = req.body;

    // Логируем запрос на создание пользователя
    logger.info(`Request: Attempting to create user with name: ${name}, city: ${city}, phone: ${phone}, email: ${email}`);

    if (!name) {
        logger.error(`Error: Missing required field 'name' in the request`);
        return res.status(400).json({ error: "Поле name обязательно" });
    }

    db.run("INSERT INTO users (name, city, phone, email, registration_date, balance) VALUES (?, ?, ?, ?, ?, ?)",
        [name, city, phone, email, registration_date, balance], function(err) {
        if (err) {
            logger.error(`Error: Failed to create user. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное создание пользователя
        logger.info(`Success: User created successfully with ID: ${this.lastID}, name: ${name}, city: ${city}, phone: ${phone}, email: ${email}`);

        res.json({ id: this.lastID, name, city, phone, email, registration_date, balance });
    });
});

/**
 * @swagger
 * /users/{id}/orders:
 *   post:
 *     summary: Создание заказа
 *     description: Позволяет пользователю создать новый заказ. Требуется авторизация.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя, для которого создаётся заказ
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               item:
 *                 type: string
 *                 example: "Игровой ноутбук ASUS"
 *               amount:
 *                 type: integer
 *                 example: 120000
 *               date:
 *                 type: string
 *                 example: "2024-02-25"
 *               payment_method:
 *                 type: string
 *                 example: "Карта"
 *               status:
 *                 type: string
 *                 example: "Оплачен"
 *     responses:
 *       200:
 *         description: Заказ успешно создан
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 message:
 *                   type: string
 *                   example: "Order created successfully"
 *                 order_id:
 *                   type: integer
 *                   example: 101
 *       400:
 *         description: Ошибка - некорректные данные
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 error:
 *                   type: string
 *                   example: "Некорректные данные"
 */

// Создание заказа
app.post('/users/:id/orders', authenticateToken, (req, res) => {
    const { item, amount, date, payment_method, status } = req.body;
    const userId = req.params.id;

    // Логируем запрос на создание заказа
    logger.info(`Request: Attempting to create order for user ID: ${userId}, item: ${item}, amount: ${amount}, date: ${date}, payment method: ${payment_method}, status: ${status}`);

    db.run("INSERT INTO orders (user_id, item, amount, date, payment_method, status) VALUES (?, ?, ?, ?, ?, ?)",
        [userId, item, amount, date, payment_method, status], function(err) {
        if (err) {
            // Логируем ошибку, если заказ не удалось создать
            logger.error(`Error: Failed to create order for user ID: ${userId}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное создание заказа
        logger.info(`Success: Order created successfully for user ID: ${userId}, order ID: ${this.lastID}, item: ${item}`);

        res.json({ message: "Order created successfully", order_id: this.lastID });
    });
});
/**
 * @swagger
 * /company-info:
 *   get:
 *     summary: Получить информацию о компании
 *     description: Возвращает основные сведения о компании, включая адрес, телефон и режим работы.
 *     security: []  # 👈 Отключаем авторизацию для этого запроса
 *     responses:
 *       200:
 *         description: Успешный ответ
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 name:
 *                   type: string
 *                   example: "ООО Тестовая Компания"
 *                 address:
 *                   type: string
 *                   example: "г. Москва, ул. Примерная, д. 10"
 *                 phone:
 *                   type: string
 *                   example: "+7 900 123 45 67"
 *                 working_hours:
 *                   type: string
 *                   example: "Пн-Пт 9:00 - 18:00"
 */

// Эндпоинт для получения информации о компании
// Получение информации о компании
app.get('/company-info', (req, res) => {
    // Логируем запрос на получение информации о компании
    logger.info('Request: Fetching company information');

    const companyInfo = {
        name: "ООО Тестовая Компания",
        address: "г. Москва, ул. Примерная, д. 10",
        phone: "+7 900 123 45 67",
        working_hours: "Пн-Пт 9:00 - 18:00"
    };

    // Логируем успешный ответ с информацией о компании
    logger.info('Success: Company information fetched successfully');

    res.json(companyInfo);
});

/**
 * @swagger
 * /users/{id}:
 *   patch:
 *     summary: Частичное обновление информации о пользователе
 *     description: Позволяет обновить только определённые поля пользователя. Требуется авторизация.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               city:
 *                 type: string
 *                 example: "Санкт-Петербург"
 *               phone:
 *                 type: string
 *                 example: "+7 911 123 45 67"
 *     responses:
 *       200:
 *         description: Данные пользователя успешно обновлены
 */
// Частичное обновление информации о пользователе
app.patch('/users/:id', authenticateToken, (req, res) => {
    const { city, phone } = req.body;
    const userId = req.params.id;

    // Логируем запрос на частичное обновление данных
    logger.info(`Request: Attempting to update user ID: ${userId}, city: ${city}, phone: ${phone}`);

    if (!city && !phone) {
        logger.error(`Error: No fields to update for user ID: ${userId}`);
        return res.status(400).json({ error: "Необходимо передать хотя бы одно поле для обновления" });
    }

    db.run("UPDATE users SET city = COALESCE(?, city), phone = COALESCE(?, phone) WHERE id = ?",
        [city, phone, userId], function(err) {
        if (err) {
            logger.error(`Error: Failed to update user ID: ${userId}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное обновление данных пользователя
        logger.info(`Success: User ID: ${userId} data updated successfully. City: ${city}, Phone: ${phone}`);

        res.json({ message: "Данные пользователя успешно обновлены" });
    });
});

/**
 * @swagger
 * /users/{id}:
 *   put:
 *     summary: Полное обновление информации о пользователе
 *     description: Позволяет полностью заменить информацию о пользователе. Требуется авторизация.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - name: id
 *         in: path
 *         required: true
 *         description: ID пользователя
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *                 example: "Алексей Смирнов"
 *               city:
 *                 type: string
 *                 example: "Казань"
 *               phone:
 *                 type: string
 *                 example: "+7 912 345 67 89"
 *               email:
 *                 type: string
 *                 example: "alex@example.com"
 *               registration_date:
 *                 type: string
 *                 example: "2024-01-15"
 *               balance:
 *                 type: integer
 *                 example: 15000
 *     responses:
 *       200:
 *         description: Информация о пользователе полностью обновлена
 */
// Полное обновление информации о пользователе
app.put('/users/:id', authenticateToken, (req, res) => {
    const { name, city, phone, email, registration_date, balance } = req.body;
    const userId = req.params.id;

    // Логируем запрос на полное обновление данных
    logger.info(`Request: Attempting to fully update user ID: ${userId}, name: ${name}, city: ${city}, phone: ${phone}, email: ${email}, registration_date: ${registration_date}, balance: ${balance}`);

    if (!name || !city || !phone || !email || !registration_date || balance === undefined) {
        logger.error(`Error: Missing required fields for user ID: ${userId}`);
        return res.status(400).json({ error: "Все поля должны быть заполнены" });
    }

    db.run("UPDATE users SET name = ?, city_id = ?, phone = ?, email = ?, registration_date = ?, balance = ? WHERE id = ?",
        [name, city, phone, email, registration_date, balance, userId], function(err) {
        if (err) {
            logger.error(`Error: Failed to update user ID: ${userId}. Error: ${err.message}`);
            return res.status(500).json({ error: err.message });
        }

        // Логируем успешное обновление данных пользователя
        logger.info(`Success: User ID: ${userId} information updated successfully`);

        res.json({ message: "Информация о пользователе полностью обновлена" });
    });
});

/**
 * @swagger
 * /error:
 *   get:
 *     summary: Искусственно вызвать ошибку 500
 *     description: Эндпоинт, который всегда возвращает 500 ошибку (для тестирования).
 *     responses:
 *       500:
 *         description: Ошибка сервера (тестовая)
 */
// Искусственно вызвать ошибку 500 для тестирования
app.get('/error', (req, res) => {
    const errorMessage = "Тестовая ошибка сервера!";

    // Логируем запрос на вызов ошибки
    logger.info('Request: Triggering test error for testing purposes');

    // Логируем саму ошибку
    logger.error(`Error: ${errorMessage}`);

    // Генерируем ошибку, которая будет поймана middleware для ошибок
    throw new Error(errorMessage);
});
/**
 * @swagger
 * /secure-endpoint:
 *   get:
 *     summary: Запрос с обязательным хэдером
 *     description: Требует заголовок `X-Custom-Header`, иначе возвращает 400 Bad Request.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: header
 *         name: X-Custom-Header
 *         required: true
 *         schema:
 *           type: string
 *         description: Обязательный заголовок для выполнения запроса
 *     responses:
 *       200:
 *         description: Успешный запрос
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 message:
 *                   type: string
 *                   example: "Запрос выполнен успешно"
 *       400:
 *         description: Ошибка - отсутствует заголовок X-Custom-Header
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 error:
 *                   type: string
 *                   example: "Missing required header: X-Custom-Header"
 */
// Запрос с обязательным хэдером
app.get('/secure-endpoint', authenticateToken, (req, res) => {
    const customHeader = req.headers['x-custom-header'];

    // Логируем запрос и проверку наличия заголовка
    logger.info('Request: Checking for X-Custom-Header in the request');

    if (!customHeader) {
        // Логируем ошибку, если заголовок отсутствует
        logger.error('Error: Missing required header: X-Custom-Header');
        return res.status(400).json({ error: "Missing required header: X-Custom-Header" });
    }

    // Логируем успешное выполнение запроса
    logger.info('Success: X-Custom-Header found, request processed successfully');

    res.json({ message: "Запрос выполнен успешно" });
});
const multer = require('multer');
const path = require('path');
const fs = require('fs');

// Папка для загрузки файлов
const uploadDir = 'uploads/';

// Проверка, существует ли папка, если нет - создаём её
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
    logger.info(`Created upload directory: ${uploadDir}`);
}

// Настройка хранения файлов
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, uploadDir); // Папка для загрузки
    },
    filename: function (req, file, cb) {
        const uniqueName = Date.now() + path.extname(file.originalname); // Уникальное имя файла
        cb(null, uniqueName);
        logger.info(`File uploaded: ${uniqueName} (${file.mimetype})`); // Логируем загруженный файл
    }
});

// Фильтр: разрешаем только изображения
const fileFilter = (req, file, cb) => {
    const allowedTypes = ['image/jpeg', 'image/png', 'image/gif'];
    if (allowedTypes.includes(file.mimetype)) {
        cb(null, true);
    } else {
        logger.error(`Error: Invalid file type attempted to upload: ${file.mimetype}`);
        cb(new Error('Разрешены только изображения!'), false);
    }
};

// Настройка multer
const upload = multer({ 
    storage: storage, 
    fileFilter: fileFilter,
    limits: { fileSize: 10 * 1024 * 1024 } // Ограничение размера файла (10MB)
});

module.exports = upload;

/**
 * @swagger
 * /upload:
 *   post:
 *     summary: Загрузка изображения
 *     description: Позволяет загрузить изображение (jpeg, png, gif). Требует авторизации.
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         multipart/form-data:
 *           schema:
 *             type: object
 *             properties:
 *               file:
 *                 type: string
 *                 format: binary
 *     responses:
 *       200:
 *         description: Файл успешно загружен
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 message:
 *                   type: string
 *                   example: "Файл успешно загружен"
 *                 filename:
 *                   type: string
 *                   example: "1701234567890.png"
 *       400:
 *         description: Ошибка - неправильный формат файла
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 error:
 *                   type: string
 *                   example: "Разрешены только изображения!"
 */
// Загрузка файла
app.post('/upload', authenticateToken, upload.single('file'), (req, res) => {
    // Логируем запрос на загрузку файла
    logger.info('Request: Attempting to upload a file');

    if (!req.file) {
        logger.error('Error: No file uploaded or invalid format!');
        return res.status(400).json({ error: "Файл не загружен или неверный формат!" });
    }

    // Логируем успешную загрузку файла
    logger.info(`Success: File uploaded successfully. Filename: ${req.file.filename}, File type: ${req.file.mimetype}`);

    res.json({ message: "Файл успешно загружен", filename: req.file.filename });
});


const fs = require('fs');


/**
 * @swagger
 * /upload-base64:
 *   post:
 *     summary: Загрузка изображения в Base64
 *     description: Принимает изображение в формате Base64 и сохраняет его в файл.
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               image_base64:
 *                 type: string
 *                 example: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA..."
 *     responses:
 *       200:
 *         description: Файл успешно загружен
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 message:
 *                   type: string
 *                   example: "Файл успешно загружен"
 *                 filename:
 *                   type: string
 *                   example: "1701234567890.png"
 *       400:
 *         description: Ошибка - некорректный формат данных
 */
// Загрузка изображения в Base64
app.post('/upload-base64', authenticateToken, (req, res) => {
    const { image_base64 } = req.body;

    // Логируем полученные данные
    logger.info("Request: Received base64 data for file upload");

    if (!image_base64) {
        logger.error("Error: Missing 'image_base64' field in the request");
        return res.status(400).json({ error: "Отсутствует поле image_base64" });
    }

    const matches = image_base64.match(/^data:image\/(\w+);base64,(.+)$/);
    if (!matches) {
        logger.error("Error: Invalid Base64 format");
        return res.status(400).json({ error: "Некорректный формат Base64" });
    }

    const ext = matches[1]; 
    const base64Data = matches[2];
    const filename = `${Date.now()}.${ext}`;
    const filepath = path.join('uploads', filename);

    // Логируем путь, куда будет сохранен файл
    logger.info(`Info: Saving file to path: ${filepath}`);

    // Проверяем и создаем папку, если она не существует
    if (!fs.existsSync('uploads')) {
        fs.mkdirSync('uploads');
        logger.info("Info: Created 'uploads' directory");
    }

    // Записываем файл
    fs.writeFile(filepath, base64Data, 'base64', (err) => {
        if (err) {
            logger.error(`Error: Failed to save file. ${err.message}`);
            return res.status(500).json({ error: "Ошибка сохранения файла" });
        }

        // Логируем успешную загрузку файла
        logger.info(`Success: File uploaded successfully. Filename: ${filename}`);

        res.json({ message: "Файл успешно загружен", filename });
    });
});
/**
 * @swagger
 * /uploads/{filename}:
 *   get:
 *     summary: Скачать изображение по имени файла
 *     description: Возвращает загруженное изображение по имени файла.
 *     parameters:
 *       - in: path
 *         name: filename
 *         required: true
 *         schema:
 *           type: string
 *         description: Имя файла изображения
 *     responses:
 *       200:
 *         description: Успешный ответ (изображение)
 *         content:
 *           image/png:
 *             schema:
 *               type: string
 *               format: binary
 *       404:
 *         description: Файл не найден
 */
// Запрос на скачивание файла
app.get('/uploads/:filename', (req, res) => {
    const filename = req.params.filename;
    const filepath = path.join(__dirname, 'uploads', filename); // Используем uploads

    // Логируем запрос на скачивание файла
    logger.info(`Request: Attempting to download file: ${filename}`);

    if (!fs.existsSync(filepath)) {
        // Логируем ошибку, если файл не найден
        logger.error(`Error: File not found: ${filename}`);
        return res.status(404).json({ error: "Файл не найден" });
    }

    // Логируем успешное скачивание файла
    logger.info(`Success: File ${filename} found and sent for download`);

    res.sendFile(filepath);
});

// Запуск сервера
app.listen(PORT, () => {
    logger.info(`Server running on http://localhost:${PORT}`);
});

// Логирование ошибок
app.use((err, req, res, next) => {
    logger.error(`Error: ${err.message} - Stack: ${err.stack}`);
    res.status(500).json({ error: 'Internal Server Error' });
});