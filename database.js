const dotenv = require('dotenv');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const mysql = require('mysql2');

dotenv.config();

const DB_DRIVER = (process.env.DB_DRIVER || 'sqlite').toLowerCase();
const SQLITE_FILE = path.join(__dirname, 'ecoart.db');
let db = null;
let currentDriver = 'sqlite';

function isSelectQuery(sql) {
    return /^\s*(SELECT|PRAGMA|EXPLAIN|WITH)\b/i.test(sql);
}

function sqliteQuery(sql, params, callback) {
    if (typeof params === 'function') {
        callback = params;
        params = [];
    }
    params = params || [];
    callback = typeof callback === 'function' ? callback : () => {};

    if (isSelectQuery(sql)) {
        db.all(sql, params, callback);
        return;
    }

    db.run(sql, params, function (err) {
        if (err) return callback(err);
        callback(null, { affectedRows: this.changes, insertId: this.lastID });
    });
}

function mysqlQuery(sql, params, callback) {
    if (typeof params === 'function') {
        callback = params;
        params = [];
    }
    callback = typeof callback === 'function' ? callback : () => {};
    db.query(sql, params, callback);
}

function createTablesSQLite() {
    db.serialize(() => {
        db.run('PRAGMA foreign_keys = ON');

        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT,
                email TEXT UNIQUE,
                password TEXT,
                rol TEXT DEFAULT 'usuario'
            )
        `);

        db.run(`
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT,
                descripcion TEXT,
                precio REAL,
                stock INTEGER DEFAULT 10,
                categoria TEXT,
                imagen TEXT,
                huellaCarbono REAL,
                puntuacionPromedio REAL DEFAULT 0,
                usuarioId INTEGER
            )
        `);

        db.run(`
            CREATE TABLE IF NOT EXISTS reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuarioId INTEGER,
                productoId INTEGER,
                puntuacion INTEGER,
                comentario TEXT,
                codigoDescuento TEXT,
                fecha DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuarioId) REFERENCES users(id),
                FOREIGN KEY (productoId) REFERENCES products(id)
            )
        `);

        db.run(`
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuarioId INTEGER,
                titulo TEXT,
                descripcion TEXT,
                imagen TEXT,
                productoId INTEGER,
                fecha DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuarioId) REFERENCES users(id),
                FOREIGN KEY (productoId) REFERENCES products(id)
            )
        `);

        db.run(`
            CREATE TABLE IF NOT EXISTS questions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                productoId INTEGER,
                usuarioId INTEGER,
                pregunta TEXT,
                respuesta TEXT,
                fecha DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (productoId) REFERENCES products(id),
                FOREIGN KEY (usuarioId) REFERENCES users(id)
            )
        `);
    });
}

function createTablesMySQL(pool) {
    const queries = [
        `CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            nombre VARCHAR(100),
            email VARCHAR(100) UNIQUE,
            password VARCHAR(255),
            rol VARCHAR(50) DEFAULT 'usuario'
        )`,
        `CREATE TABLE IF NOT EXISTS products (
            id INT AUTO_INCREMENT PRIMARY KEY,
            nombre VARCHAR(100),
            descripcion TEXT,
            precio DECIMAL(10,2),
            stock INT DEFAULT 10,
            categoria VARCHAR(50),
            imagen VARCHAR(255),
            huellaCarbono DECIMAL(5,2),
            puntuacionPromedio DECIMAL(3,2) DEFAULT 0,
            usuarioId INT NULL
        )`,
        `CREATE TABLE IF NOT EXISTS reviews (
            id INT AUTO_INCREMENT PRIMARY KEY,
            usuarioId INT,
            productoId INT,
            puntuacion INT CHECK (puntuacion BETWEEN 1 AND 5),
            comentario TEXT,
            codigoDescuento VARCHAR(20),
            fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (usuarioId) REFERENCES users(id),
            FOREIGN KEY (productoId) REFERENCES products(id)
        )`,
        `CREATE TABLE IF NOT EXISTS projects (
            id INT AUTO_INCREMENT PRIMARY KEY,
            usuarioId INT,
            titulo VARCHAR(100),
            descripcion TEXT,
            imagen VARCHAR(255),
            productoId INT,
            fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (usuarioId) REFERENCES users(id),
            FOREIGN KEY (productoId) REFERENCES products(id)
        )`,
        `CREATE TABLE IF NOT EXISTS questions (
            id INT AUTO_INCREMENT PRIMARY KEY,
            productoId INT,
            usuarioId INT,
            pregunta TEXT,
            respuesta TEXT,
            fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (productoId) REFERENCES products(id),
            FOREIGN KEY (usuarioId) REFERENCES users(id)
        )`
    ];

    let pending = queries.length;
    queries.forEach((sql) => {
        pool.query(sql, (err) => {
            if (err) console.error('❌ Error al crear tabla MySQL:', err.message);
            pending -= 1;
            if (pending === 0) {
                console.log('✅ Esquema MySQL listo');
            }
        });
    });
}

function initSQLite() {
    currentDriver = 'sqlite';
    db = new sqlite3.Database(SQLITE_FILE, (err) => {
        if (err) {
            console.error('❌ Error al abrir SQLite:', err.message);
            process.exit(1);
        }
        console.log('✅ Usando SQLite local', SQLITE_FILE);
        createTablesSQLite();
    });
}

function initMySQL() {
    currentDriver = 'mysql';
    const pool = mysql.createPool({
        host: process.env.DB_HOST || 'localhost',
        user: process.env.DB_USER || 'root',
        password: process.env.DB_PASSWORD || '',
        database: process.env.DB_NAME || 'ecoart',
        port: parseInt(process.env.DB_PORT, 10) || 3306,
        waitForConnections: true,
        connectionLimit: parseInt(process.env.DB_CONNECTION_LIMIT, 10) || 10,
        queueLimit: 0
    });

    // Asignamos el pool de inmediato: mysql2 encola las queries automáticamente
    // aunque la conexión de prueba de abajo todavía no haya confirmado nada.
    // Esto evita el "Cannot read properties of null (reading 'query')" que
    // pasaba cuando server.js llamaba a query() antes de que el callback
    // asíncrono de getConnection hubiera terminado.
    db = pool;

    pool.getConnection((err, connection) => {
        if (err) {
            console.warn('⚠️ No se pudo conectar a MySQL, usando SQLite en su lugar.');
            console.warn(err.code, err.message);
            currentDriver = 'sqlite';
            initSQLite();
            return;
        }
        console.log('✅ Conectado a MySQL');
        console.log(`📊 Base de datos: ${process.env.DB_NAME || 'ecoart'}`);
        connection.release();
        createTablesMySQL(pool);
    });
}

if (DB_DRIVER === 'mysql') {
    initMySQL();
} else {
    initSQLite();
}

function query(sql, params, callback) {
    if (currentDriver === 'mysql') {
        return mysqlQuery(sql, params, callback);
    }
    return sqliteQuery(sql, params, callback);
}

function getDriver() {
    return currentDriver;
}

module.exports = { query, getDriver };