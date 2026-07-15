const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('./database');

dotenv.config();
const app = express();

app.use(cors());
app.use(express.json());

// 🖼️ Sirve tus imágenes locales (logo, fotos del hero, del equipo, colores)
// Crea una carpeta "public/images" al lado de este server.js y pon ahí tus fotos.
// Quedarán disponibles en http://localhost:5000/images/nombre-del-archivo.jpg
app.use('/images', express.static(path.join(__dirname, 'public', 'images')));

// ============================================================
// Auth JWT (para que el usuario real sea el del token)
// ============================================================
function auth(req, res, next) {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');

    if (!token || scheme?.toLowerCase() !== 'bearer') {
        return res.status(401).json({ error: 'Falta token de autenticación' });
    }

    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET || 'secret_key');
        if (!payload || !payload.id) {
            return res.status(401).json({ error: 'Token inválido' });
        }
        req.userId = payload.id;
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Token inválido o expirado' });
    }
}

// ============================================================
// requireRole: exige que el usuario autenticado tenga uno de los
// roles indicados. SIEMPRE se usa DESPUÉS de auth (necesita req.userId).
// Además deja el rol real (leído de la BD, nunca del token/body)
// disponible en req.userRol por si la ruta lo necesita.
// ============================================================
function requireRole(...rolesPermitidos) {
    return (req, res, next) => {
        db.query('SELECT rol FROM users WHERE id = ?', [req.userId], (err, rows) => {
            if (err) {
                console.error('❌ Error al verificar rol:', err.message || err);
                return res.status(500).json({ error: 'Error al verificar permisos' });
            }
            if (!rows || rows.length === 0) {
                return res.status(403).json({ error: 'Usuario no encontrado' });
            }
            const rolReal = rows[0].rol;
            if (!rolesPermitidos.includes(rolReal)) {
                return res.status(403).json({ error: 'No tienes permiso para realizar esta acción' });
            }
            req.userRol = rolReal;
            next();
        });
    };
}

const ROLES_VALIDOS = ['usuario', 'artista', 'admin'];

console.log('📊 Verificando tablas...');

// ============ CREAR TABLAS SI NO EXISTEN (MySQL) ============
db.query(`
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        nombre VARCHAR(100),
        email VARCHAR(100) UNIQUE,
        password VARCHAR(255),
        rol VARCHAR(50) DEFAULT 'usuario'
    )
`, (err) => {
    if (err) console.log('❌ Error users:', err.message || err);
    else console.log('✅ Tabla users lista');
});

db.query(`
    CREATE TABLE IF NOT EXISTS products (
        id INT AUTO_INCREMENT PRIMARY KEY,
        nombre VARCHAR(100),
        descripcion TEXT,
        precio DECIMAL(10,2),
        stock INT DEFAULT 10,
        categoria VARCHAR(50),
        imagen VARCHAR(255),
        huellaCarbono DECIMAL(5,2),
        puntuacionPromedio DECIMAL(3,2) DEFAULT 0,
        usuarioId INT
    )
`, (err) => {
    if (err) console.log('❌ Error products:', err.message || err);
    else console.log('✅ Tabla products lista');
});

db.query(`
    CREATE TABLE IF NOT EXISTS reviews (
        id INT AUTO_INCREMENT PRIMARY KEY,
        usuarioId INT,
        productoId INT,
        puntuacion INT CHECK (puntuacion BETWEEN 1 AND 5),
        comentario TEXT,
        codigoDescuento VARCHAR(20),
        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (usuarioId) REFERENCES users(id),
        FOREIGN KEY (productoId) REFERENCES products(id)
    )
`, (err) => {
    if (err) console.log('❌ Error reviews:', err.message || err);
    else console.log('✅ Tabla reviews lista');
});

db.query(`
    CREATE TABLE IF NOT EXISTS projects (
        id INT AUTO_INCREMENT PRIMARY KEY,
        usuarioId INT,
        titulo VARCHAR(100),
        descripcion TEXT,
        imagen VARCHAR(255),
        productoId INT NULL,
        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (usuarioId) REFERENCES users(id),
        FOREIGN KEY (productoId) REFERENCES products(id) ON DELETE SET NULL
    )
`, (err) => {
    if (err) console.log('❌ Error projects:', err.message || err);
    else console.log('✅ Tabla projects lista');
});

db.query(`
    CREATE TABLE IF NOT EXISTS questions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        productoId INT,
        usuarioId INT,
        pregunta TEXT,
        respuesta TEXT,
        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (productoId) REFERENCES products(id),
        FOREIGN KEY (usuarioId) REFERENCES users(id)
    )
`, (err) => {
    if (err) console.log('❌ Error questions:', err.message || err);
    else console.log('✅ Tabla questions lista');
});

// ============ VERIFICAR SESIÓN GUARDADA ============
// El frontend guarda user+token en localStorage, pero nunca confirmaba con el
// servidor si ese token seguía siendo válido o si el usuario todavía existe.
// Esta ruta lo valida al cargar la página, en vez de confiar ciegamente.
app.get('/api/verify', auth, (req, res) => {
    db.query('SELECT id, nombre, email, rol FROM users WHERE id = ?', [req.userId], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Error al verificar sesión' });
        if (!rows || rows.length === 0) return res.status(401).json({ error: 'Usuario ya no existe' });
        res.json({ user: rows[0] });
    });
});

// ============ RUTAS DE AUTENTICACIÓN ============

app.post('/api/register', async (req, res) => {
    try {
        const { nombre, email, password } = req.body;
        let { rol } = req.body;

        if (!nombre || !email || !password) {
            return res.status(400).json({ error: 'Nombre, email y contraseña son requeridos' });
        }

        // 🔒 Nunca confiar en el rol que manda el cliente: solo se permite
        // auto-registrarse como 'usuario' o 'artista'. 'admin' se asigna
        // manualmente en la base de datos, jamás desde este endpoint público.
        if (!['usuario', 'artista'].includes(rol)) {
            rol = 'usuario';
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        db.query(
            'INSERT INTO users (nombre, email, password, rol) VALUES (?, ?, ?, ?)',
            [nombre, email, hashedPassword, rol],
            (err, result) => {
                if (err) {
                    if (err.code === 'ER_DUP_ENTRY') {
                        return res.status(400).json({ error: 'Email ya registrado' });
                    }
                    console.error('❌ Error en registro:', err.message || err);
                    return res.status(400).json({ error: err.message || 'Error al registrar usuario' });
                }

                const userId = result.insertId;
                console.log('✅ Usuario registrado con ID:', userId);

                const token = jwt.sign(
                    { id: userId },
                    process.env.JWT_SECRET || 'secret_key',
                    { expiresIn: '7d' }
                );

                res.status(201).json({
                    user: {
                        id: userId,
                        nombre,
                        email,
                        rol
                    },
                    token
                });
            }
        );
    } catch (error) {
        console.error('❌ Error en registro:', error.message || error);
        res.status(400).json({ error: error.message || 'Error al registrar usuario' });
    }
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ error: 'Email y contraseña son requeridos' });
    }

    db.query('SELECT id, nombre, email, password, rol FROM users WHERE email = ?', [email], async (err, results) => {
        if (err) {
            console.error('❌ Error en login:', err.message || err);
            return res.status(500).json({ error: 'Error al buscar usuario' });
        }

        if (results.length === 0) {
            return res.status(401).json({ error: 'Credenciales inválidas' });
        }

        const user = results[0];
        console.log('🔍 Usuario encontrado:', { id: user.id, email: user.email });

        try {
            const isMatch = await bcrypt.compare(password, user.password);
            if (!isMatch) {
                return res.status(401).json({ error: 'Credenciales inválidas' });
            }

            const token = jwt.sign(
                { id: user.id },
                process.env.JWT_SECRET || 'secret_key',
                { expiresIn: '7d' }
            );

            const userResponse = {
                id: user.id,
                nombre: user.nombre,
                email: user.email,
                rol: user.rol
            };

            console.log('✅ Login exitoso:', userResponse);
            res.json({
                user: userResponse,
                token
            });
        } catch (err) {
            console.error('❌ Error comparando password:', err.message || err);
            res.status(500).json({ error: 'Error al verificar credenciales' });
        }
    });
});

// ============ RUTAS DE PRODUCTOS ============

app.get('/api/products', (req, res) => {
    db.query('SELECT * FROM products ORDER BY id DESC', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

app.get('/api/products/:id', (req, res) => {
    db.query('SELECT * FROM products WHERE id = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) {
            return res.status(404).json({ error: 'Producto no encontrado' });
        }
        res.json(results[0]);
    });
});

// 🔒 Solo artista o admin pueden publicar productos
app.post('/api/products', auth, requireRole('artista', 'admin'), (req, res) => {
    const { nombre, descripcion, precio, stock, categoria, imagen, huellaCarbono } = req.body;
    const usuarioId = req.userId;

    if (!nombre || !precio) {
        return res.status(400).json({ error: 'Nombre y precio son requeridos' });
    }

    db.query(
        `INSERT INTO products (nombre, descripcion, precio, stock, categoria, imagen, huellaCarbono, usuarioId) 
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
            nombre,
            descripcion || '',
            parseFloat(precio),
            parseInt(stock) || 10,
            categoria || '',
            imagen || 'https://via.placeholder.com/400x400?text=EcoArt',
            parseFloat(huellaCarbono) || 0,
            usuarioId
        ],
        (err, result) => {
            if (err) return res.status(400).json({ error: err.message });
            res.status(201).json({
                id: result.insertId,
                nombre,
                descripcion,
                precio,
                stock,
                categoria,
                imagen,
                huellaCarbono,
                usuarioId
            });
        }
    );
});

// ============ PRODUCTOS DE UN USUARIO (para "Mis Productos") ============

app.get('/api/products/usuario/:usuarioId', (req, res) => {
    db.query('SELECT * FROM products WHERE usuarioId = ? ORDER BY id DESC', [req.params.usuarioId], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

// 🔒 Solo artista (dueño del producto) o admin pueden editar
app.put('/api/products/:id', auth, requireRole('artista', 'admin'), (req, res) => {
    const { nombre, descripcion, precio, stock, categoria, imagen, huellaCarbono } = req.body;
    const productId = req.params.id;

    const aplicarUpdate = () => {
        db.query(
            `UPDATE products SET 
                nombre = ?, 
                descripcion = ?, 
                precio = ?, 
                stock = ?, 
                categoria = ?, 
                imagen = ?, 
                huellaCarbono = ? 
            WHERE id = ?`,
            [
                nombre,
                descripcion || '',
                parseFloat(precio),
                parseInt(stock) || 10,
                categoria || '',
                imagen || 'https://via.placeholder.com/400x400?text=EcoArt',
                parseFloat(huellaCarbono) || 0,
                productId
            ],
            (err, result) => {
                if (err) return res.status(400).json({ error: err.message });
                if (result.affectedRows === 0) {
                    return res.status(404).json({ error: 'Producto no encontrado' });
                }
                res.json({ message: 'Producto actualizado' });
            }
        );
    };

    // El admin puede editar cualquier producto; el artista solo el suyo.
    if (req.userRol === 'admin') {
        aplicarUpdate();
    } else {
        db.query('SELECT usuarioId FROM products WHERE id = ?', [productId], (err, rows) => {
            if (err) return res.status(500).json({ error: err.message });
            if (!rows || rows.length === 0) return res.status(404).json({ error: 'Producto no encontrado' });
            if (rows[0].usuarioId !== req.userId) {
                return res.status(403).json({ error: 'No puedes editar un producto que no es tuyo' });
            }
            aplicarUpdate();
        });
    }
});

// 🔒 Solo artista (dueño del producto) o admin pueden eliminar
app.delete('/api/products/:id', auth, requireRole('artista', 'admin'), (req, res) => {
    const productId = req.params.id;

    const aplicarDelete = () => {
        db.query('DELETE FROM products WHERE id = ?', [productId], (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            if (result.affectedRows === 0) {
                return res.status(404).json({ error: 'Producto no encontrado' });
            }
            res.json({ message: 'Producto eliminado' });
        });
    };

    if (req.userRol === 'admin') {
        aplicarDelete();
    } else {
        db.query('SELECT usuarioId FROM products WHERE id = ?', [productId], (err, rows) => {
            if (err) return res.status(500).json({ error: err.message });
            if (!rows || rows.length === 0) return res.status(404).json({ error: 'Producto no encontrado' });
            if (rows[0].usuarioId !== req.userId) {
                return res.status(403).json({ error: 'No puedes eliminar un producto que no es tuyo' });
            }
            aplicarDelete();
        });
    }
});

// ============ RUTAS DE RESEÑAS ============

app.get('/api/reviews/:productId/stats', (req, res) => {
    db.query(
        `SELECT puntuacion, COUNT(*) as total 
         FROM reviews 
         WHERE productoId = ? 
         GROUP BY puntuacion`,
        [req.params.productId],
        (err, results) => {
            if (err) return res.status(500).json({ error: err.message });

            const distribucion = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
            let totalReviews = 0;
            let sumaPuntuaciones = 0;

            (results || []).forEach(row => {
                distribucion[row.puntuacion] = row.total;
                totalReviews += row.total;
                sumaPuntuaciones += row.puntuacion * row.total;
            });

            const promedio = totalReviews > 0 ? (sumaPuntuaciones / totalReviews) : 0;

            res.json({
                promedio: parseFloat(promedio.toFixed(1)),
                totalReviews,
                distribucion
            });
        }
    );
});

app.get('/api/reviews/:productId', (req, res) => {
    db.query(
        `SELECT reviews.*, users.nombre as usuarioNombre 
         FROM reviews 
         JOIN users ON reviews.usuarioId = users.id 
         WHERE reviews.productoId = ?
         ORDER BY reviews.fecha DESC`,
        [req.params.productId],
        (err, results) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json(results || []);
        }
    );
});

app.post('/api/reviews', auth, (req, res) => {
    const { productoId, puntuacion, comentario } = req.body;
    const usuarioId = req.userId;

    if (!productoId || !puntuacion) {
        return res.status(400).json({ error: 'Faltan datos requeridos: productoId, puntuacion' });
    }

    if (puntuacion < 1 || puntuacion > 5) {
        return res.status(400).json({ error: 'La puntuación debe ser entre 1 y 5' });
    }

    const codigo = `ECO${Date.now().toString().slice(-6)}${Math.random().toString(36).slice(2, 5).toUpperCase()}`;

    db.query(
        'INSERT INTO reviews (usuarioId, productoId, puntuacion, comentario, codigoDescuento) VALUES (?, ?, ?, ?, ?)',
        [usuarioId, productoId, parseInt(puntuacion), comentario || '', codigo],
        (err, result) => {
            if (err) {
                console.error('❌ Error al guardar reseña:', err.message || err);
                return res.status(400).json({ error: err.message || 'Error al guardar la reseña' });
            }

            db.query('SELECT AVG(puntuacion) as avgRating FROM reviews WHERE productoId = ?', [productoId], (err, rows) => {
                if (!err && rows[0]) {
                    const avgRating = parseFloat(rows[0].avgRating) || 0;
                    db.query('UPDATE products SET puntuacionPromedio = ? WHERE id = ?', [avgRating, productoId]);
                }
            });

            res.status(201).json({
                id: result.insertId,
                usuarioId,
                productoId,
                puntuacion,
                comentario,
                codigoDescuento: codigo
            });
        }
    );
});

// ============ QUIZ ============

app.post('/api/quiz', (req, res) => {
    const { emocion } = req.body;
    let query = 'SELECT * FROM products LIMIT 3';
    let params = [];

    if (emocion === 'alegria') {
        query = 'SELECT * FROM products WHERE categoria IN (?, ?, ?) LIMIT 3';
        params = ['amarillo', 'naranja', 'rojo'];
    } else if (emocion === 'calma') {
        query = 'SELECT * FROM products WHERE categoria IN (?, ?, ?) LIMIT 3';
        params = ['azul', 'verde', 'morado'];
    } else if (emocion === 'pasion') {
        query = 'SELECT * FROM products WHERE categoria IN (?, ?, ?) LIMIT 3';
        params = ['rojo', 'magenta', 'naranja'];
    }

    db.query(query, params, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ recomendaciones: results || [] });
    });
});

// ============ PROYECTOS ============

app.get('/api/projects', (req, res) => {
    db.query(`
        SELECT projects.*, users.nombre as usuarioNombre, products.nombre as productoNombre
        FROM projects
        JOIN users ON projects.usuarioId = users.id
        LEFT JOIN products ON projects.productoId = products.id
        ORDER BY projects.fecha DESC
    `, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

// 🔒 Requiere sesión: usa el usuario del token, no el que venga en el body
app.post('/api/projects', auth, (req, res) => {
    const { titulo, descripcion, imagen, productoId } = req.body;
    const usuarioId = req.userId;

    if (!titulo) {
        return res.status(400).json({ error: 'Título es requerido' });
    }
    db.query(
        'INSERT INTO projects (usuarioId, titulo, descripcion, imagen, productoId) VALUES (?, ?, ?, ?, ?)',
        [usuarioId, titulo, descripcion || '', imagen || 'https://via.placeholder.com/400x400?text=Proyecto', productoId || null],
        (err, result) => {
            if (err) return res.status(400).json({ error: err.message });
            res.status(201).json({ id: result.insertId, titulo, descripcion, imagen, productoId });
        }
    );
});

// ============ PREGUNTAS ============

app.get('/api/questions/:productId', (req, res) => {
    db.query(`
        SELECT questions.*, users.nombre as usuarioNombre
        FROM questions
        JOIN users ON questions.usuarioId = users.id
        WHERE questions.productoId = ?
        ORDER BY questions.fecha DESC
    `, [req.params.productId], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

app.post('/api/questions', auth, (req, res) => {
    const { productoId, pregunta } = req.body;
    const usuarioId = req.userId;

    if (!productoId || !usuarioId || !pregunta) {
        return res.status(400).json({ error: 'Faltan datos requeridos' });
    }

    db.query(
        'INSERT INTO questions (productoId, usuarioId, pregunta) VALUES (?, ?, ?)',
        [productoId, usuarioId, pregunta],
        (err, result) => {
            if (err) return res.status(400).json({ error: err.message });
            res.status(201).json({ id: result.insertId, productoId, usuarioId, pregunta });
        }
    );
});

// 🔒 Solo el artista/admin dueño del producto puede responder la pregunta
app.put('/api/questions/:id', auth, requireRole('artista', 'admin'), (req, res) => {
    const { respuesta } = req.body;
    const questionId = req.params.id;

    if (!respuesta) {
        return res.status(400).json({ error: 'Respuesta es requerida' });
    }

    const aplicarUpdate = () => {
        db.query(
            'UPDATE questions SET respuesta = ? WHERE id = ?',
            [respuesta, questionId],
            (err, result) => {
                if (err) return res.status(400).json({ error: err.message });
                if (result.affectedRows === 0) {
                    return res.status(404).json({ error: 'Pregunta no encontrada' });
                }
                res.json({ message: 'Respuesta agregada' });
            }
        );
    };

    if (req.userRol === 'admin') {
        aplicarUpdate();
    } else {
        db.query(
            `SELECT products.usuarioId FROM questions
             JOIN products ON questions.productoId = products.id
             WHERE questions.id = ?`,
            [questionId],
            (err, rows) => {
                if (err) return res.status(500).json({ error: err.message });
                if (!rows || rows.length === 0) return res.status(404).json({ error: 'Pregunta no encontrada' });
                if (rows[0].usuarioId !== req.userId) {
                    return res.status(403).json({ error: 'Solo puedes responder preguntas de tus propios productos' });
                }
                aplicarUpdate();
            }
        );
    }
});

// ============ RANKING ============

app.get('/api/ranking', (req, res) => {
    db.query(`
        SELECT 
            users.id,
            users.nombre,
            COUNT(reviews.id) as totalReviews,
            COALESCE(AVG(reviews.puntuacion), 0) as avgRating,
            COUNT(projects.id) as totalProjects
        FROM users
        LEFT JOIN reviews ON reviews.usuarioId = users.id
        LEFT JOIN projects ON projects.usuarioId = users.id
        WHERE users.rol = 'artista' OR users.rol = 'admin'
        GROUP BY users.id
        ORDER BY totalReviews DESC, avgRating DESC
        LIMIT 10
    `, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

// ============ DASHBOARD ============
// Solo puedes ver tu propio dashboard (o el admin puede ver cualquiera)
app.get('/api/dashboard/:userId', auth, (req, res) => {
    const userId = req.params.userId;

    const responder = () => {
        db.query('SELECT COUNT(*) as totalProducts FROM products WHERE usuarioId = ?', [userId], (err, products) => {
            if (err) return res.status(500).json({ error: err.message });

            db.query(`
                SELECT AVG(puntuacion) as avgRating, COUNT(*) as totalReviews 
                FROM reviews 
                WHERE productoId IN (SELECT id FROM products WHERE usuarioId = ?)
            `, [userId], (err, reviews) => {
                if (err) return res.status(500).json({ error: err.message });

                db.query('SELECT COUNT(*) as totalProjects FROM projects WHERE usuarioId = ?', [userId], (err, projects) => {
                    if (err) return res.status(500).json({ error: err.message });

                    res.json({
                        totalProducts: products[0]?.totalProducts || 0,
                        avgRating: parseFloat(reviews[0]?.avgRating) || 0,
                        totalReviews: reviews[0]?.totalReviews || 0,
                        totalProjects: projects[0]?.totalProjects || 0
                    });
                });
            });
        });
    };

    if (String(req.userId) === String(userId)) {
        responder();
    } else {
        db.query('SELECT rol FROM users WHERE id = ?', [req.userId], (err, rows) => {
            if (err || !rows.length) return res.status(500).json({ error: 'Error al verificar permisos' });
            if (rows[0].rol !== 'admin') {
                return res.status(403).json({ error: 'No puedes ver el panel de otro usuario' });
            }
            responder();
        });
    }
});

// ============ RUTAS EXCLUSIVAS DE ADMIN ============
// Estas rutas NO existen para artista ni usuario — son lo que hace
// que el rol admin sea realmente distinto, no solo "artista con otro nombre".

// Estadísticas globales de toda la plataforma
app.get('/api/admin/stats', auth, requireRole('admin'), (req, res) => {
    db.query('SELECT COUNT(*) as total FROM users', (err, usersCount) => {
        if (err) return res.status(500).json({ error: err.message });
        db.query('SELECT COUNT(*) as total FROM products', (err, productsCount) => {
            if (err) return res.status(500).json({ error: err.message });
            db.query('SELECT COUNT(*) as total, COALESCE(AVG(puntuacion),0) as promedio FROM reviews', (err, reviewsCount) => {
                if (err) return res.status(500).json({ error: err.message });
                db.query('SELECT COUNT(*) as total FROM questions WHERE respuesta IS NULL', (err, pendientes) => {
                    if (err) return res.status(500).json({ error: err.message });
                    db.query(`SELECT rol, COUNT(*) as total FROM users GROUP BY rol`, (err, porRol) => {
                        if (err) return res.status(500).json({ error: err.message });
                        res.json({
                            totalUsuarios: usersCount[0]?.total || 0,
                            totalProductos: productsCount[0]?.total || 0,
                            totalReviews: reviewsCount[0]?.total || 0,
                            promedioGlobal: parseFloat(reviewsCount[0]?.promedio) || 0,
                            preguntasPendientes: pendientes[0]?.total || 0,
                            usuariosPorRol: porRol || []
                        });
                    });
                });
            });
        });
    });
});

// 👥 Listar todos los usuarios de la plataforma (nunca se expone el password)
app.get('/api/admin/users', auth, requireRole('admin'), (req, res) => {
    db.query('SELECT id, nombre, email, rol FROM users ORDER BY id DESC', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

// Cambiar el rol de cualquier usuario (esto es lo que hace al admin "controlar" la plataforma)
app.put('/api/admin/users/:id/rol', auth, requireRole('admin'), (req, res) => {
    const { rol } = req.body;
    if (!ROLES_VALIDOS.includes(rol)) {
        return res.status(400).json({ error: 'Rol inválido' });
    }
    // Un admin no puede quitarse a sí mismo el rol de admin por accidente y quedar la plataforma sin ningún admin
    if (String(req.userId) === String(req.params.id) && rol !== 'admin') {
        return res.status(400).json({ error: 'No puedes quitarte tu propio rol de admin' });
    }
    db.query('UPDATE users SET rol = ? WHERE id = ?', [rol, req.params.id], (err, result) => {
        if (err) return res.status(400).json({ error: err.message });
        if (result.affectedRows === 0) return res.status(404).json({ error: 'Usuario no encontrado' });
        res.json({ message: 'Rol actualizado', id: req.params.id, rol });
    });
});

// 🗑️ Eliminar un usuario (solo admin)
app.delete('/api/admin/users/:id', auth, requireRole('admin'), (req, res) => {
    if (String(req.userId) === String(req.params.id)) {
        return res.status(400).json({ error: 'No puedes eliminar tu propia cuenta de admin' });
    }
    db.query('DELETE FROM users WHERE id = ?', [req.params.id], (err, result) => {
        if (err) return res.status(400).json({ error: err.message });
        if (result.affectedRows === 0) return res.status(404).json({ error: 'Usuario no encontrado' });
        res.json({ message: 'Usuario eliminado' });
    });
});

//  Ver TODAS las preguntas de TODOS los productos (no solo las de mis productos)
app.get('/api/admin/questions', auth, requireRole('admin'), (req, res) => {
    db.query(`
        SELECT questions.*, users.nombre as usuarioNombre, products.nombre as productoNombre, products.usuarioId as productoDuenoId
        FROM questions
        JOIN users ON questions.usuarioId = users.id
        JOIN products ON questions.productoId = products.id
        ORDER BY (questions.respuesta IS NOT NULL), questions.fecha DESC
    `, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results || []);
    });
});

// ============ HEALTH ============

app.get('/api/health', (req, res) => {
    res.json({
        status: 'OK',
        message: 'EcoArt funcionando',
        database: db.getDriver ? db.getDriver() : 'desconocido',
        timestamp: new Date().toISOString()
    });
});

// ============ MANEJO DE ERRORES ============

app.use((req, res) => {
    res.status(404).json({ error: 'Ruta no encontrada' });
});

app.use((err, req, res, next) => {
    console.error('❌ Error:', err);
    res.status(500).json({ error: 'Algo salió mal' });
});

// ============ INICIAR SERVIDOR ============

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log('===================================');
    console.log('EcoArt - Servidor');
    console.log('===================================');
    console.log(`Servidor: http://localhost:${PORT}`);
    console.log('===================================');
});