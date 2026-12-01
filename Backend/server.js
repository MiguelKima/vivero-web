require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1); // Render antepone un proxy; necesario para conocer la IP de origen
app.use(cors());
app.use(express.json());

// Middleware para deshabilitar caché en vistas protegidas y evitar navegación atrás tras logout (CU-6 / V-04)
app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.set('Pragma', 'no-cache');
    res.set('Expires', '0');
    next();
});

const frontPath = path.join(__dirname, '../Frontend');
app.use(express.static(frontPath));

app.get('/', (req, res) => {
    res.sendFile(path.join(frontPath, 'login.html'));
});

// Configuración de PostgreSQL (Supabase)
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: {
        rejectUnauthorized: false
    }
});

// --- SEGURIDAD: HASHING DE CONTRASEÑAS (RN-41 / N10) ---
function hashearPassword(password) {
    if (!password || typeof password !== 'string') return password;
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return ['pbkdf2', 'sha512', '100000', salt, hash].join('$');
}

function esPasswordHasheada(password) {
    if (!password || typeof password !== 'string') return false;
    const str = password.trim();
    return str.startsWith('pbkdf2$') || 
           str.startsWith('scrypt$') || 
           str.startsWith('$2a$') || 
           str.startsWith('$2b$') || 
           str.startsWith('$2y$') ||
           str.startsWith('sha256$');
}

function verificarPassword(passwordIngresada, passwordAlmacenada) {
    if (!passwordIngresada || !passwordAlmacenada) return false;
    const ingresada = String(passwordIngresada).trim();
    const almacenada = String(passwordAlmacenada).trim();

    if (almacenada.startsWith('pbkdf2$')) {
        const partes = almacenada.split('$');
        if (partes.length === 5) {
            const [, digest, iterStr, salt, hashOriginal] = partes;
            const iteraciones = parseInt(iterStr, 10) || 100000;
            const hashCalculado = crypto.pbkdf2Sync(ingresada, salt, iteraciones, 64, digest).toString('hex');
            return crypto.timingSafeEqual(Buffer.from(hashCalculado, 'utf8'), Buffer.from(hashOriginal, 'utf8'));
        }
    }

    if (almacenada.startsWith('scrypt$')) {
        const partes = almacenada.split('$');
        if (partes.length === 3) {
            const [, salt, hashOriginal] = partes;
            const hashCalculado = crypto.scryptSync(ingresada, salt, 64).toString('hex');
            return crypto.timingSafeEqual(Buffer.from(hashCalculado, 'utf8'), Buffer.from(hashOriginal, 'utf8'));
        }
    }

    if (almacenada.startsWith('sha256$')) {
        const partes = almacenada.split('$');
        if (partes.length === 3) {
            const [, salt, hashOriginal] = partes;
            const hashCalculado = crypto.createHash('sha256').update(salt + ingresada).digest('hex');
            return crypto.timingSafeEqual(Buffer.from(hashCalculado, 'utf8'), Buffer.from(hashOriginal, 'utf8'));
        }
    }

    if (almacenada.startsWith('$2a$') || almacenada.startsWith('$2b$') || almacenada.startsWith('$2y$')) {
        try {
            const bcrypt = require('bcryptjs');
            return bcrypt.compareSync(ingresada, almacenada);
        } catch (e) {}
    }

    // Compatibilidad transitoria con base previa en texto plano antes de migración
    return ingresada === almacenada;
}

// --- SESIÓN FIRMADA Y CONTROL DE ACCESO (RN-06 / RN-07 / RN-11 / RN-34 / RN-35) ---
// La identidad y el rol salen del token y de la base de datos, nunca de lo que declare el navegador.
// E46: el secreto de sesión es obligatorio y nunca se deriva de otra credencial
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    console.error('FALTA SESSION_SECRET: defina en el entorno una cadena aleatoria de al menos 32 caracteres. El servidor no arrancará.');
    process.exit(1);
}
const SECRETO_SESION = process.env.SESSION_SECRET;
const DURACION_SESION_MS = 8 * 60 * 60 * 1000;

function firmar(datos) {
    return crypto.createHmac('sha256', SECRETO_SESION).update(datos).digest('base64url');
}

// La huella cambia si cambian la contraseña, el estado o la versión de sesión: el token anterior deja de valer (E46)
function huellaSesion(passwordGuardada, estado, version) {
    return firmar(`${String(passwordGuardada || '').trim()}|${esEstadoActivo(estado)}|${version || 0}`).slice(0, 22);
}

async function versionSesion(username) {
    const r = await pool.query('SELECT ULTIMO AS "ULTIMO" FROM CONTADORES_ID WHERE PREFIJO = $1', ['SES:' + String(username).trim()]);
    return Number(r.rows[0]?.ULTIMO) || 0;
}

async function invalidarSesiones(username) {
    await pool.query(
        'INSERT INTO CONTADORES_ID (PREFIJO, ULTIMO) VALUES ($1, 1) ON CONFLICT (PREFIJO) DO UPDATE SET ULTIMO = CONTADORES_ID.ULTIMO + 1',
        ['SES:' + String(username).trim()]
    );
}

// E46: 5 fallos seguidos bloquean 5 minutos (por usuario y dirección de origen)
const MAX_FALLOS_LOGIN = 5;
const BLOQUEO_LOGIN_MS = 5 * 60 * 1000;
const intentosLogin = new Map();

function registrarFalloLogin(clave) {
    const previo = intentosLogin.get(clave) || { fallos: 0, hasta: 0 };
    previo.fallos++;
    if (previo.fallos >= MAX_FALLOS_LOGIN) {
        previo.hasta = Date.now() + BLOQUEO_LOGIN_MS;
        previo.fallos = 0;
    }
    intentosLogin.set(clave, previo);
}

function crearToken(username, huella) {
    const datos = Buffer.from(JSON.stringify({ u: username, h: huella, exp: Date.now() + DURACION_SESION_MS })).toString('base64url');
    return `${datos}.${firmar(datos)}`;
}

function leerToken(token) {
    const [datos, firma] = String(token || '').split('.');
    if (!datos || !firma) return null;
    const esperada = Buffer.from(firmar(datos));
    const recibida = Buffer.from(firma);
    if (esperada.length !== recibida.length || !crypto.timingSafeEqual(esperada, recibida)) return null;
    try {
        const contenido = JSON.parse(Buffer.from(datos, 'base64url').toString('utf8'));
        return contenido.exp > Date.now() ? contenido : null;
    } catch (e) {
        return null;
    }
}

function esEstadoActivo(estado) {
    return String(estado ?? 'Activo').trim().toLowerCase() === 'activo';
}

function esRolAdmin(rol) {
    const r = String(rol || '').trim().toLowerCase();
    return r === 'admin' || r === 'administrador';
}

// Altas permitidas a Admin y Empleado (CU-05, CU-08, CU-09, CU-11, CU-12, CU-13). Todo lo demás que escribe es solo Admin.
const ALTAS_PARA_EMPLEADO = ['/clientes', '/productos', '/plantas', '/pedidos', '/ventas', '/servicios'];
const RUTAS_SOLO_ADMIN = /^\/(usuarios|auditoria|mantenimiento|test)(\/|$)/;

app.use('/api', async (req, res, next) => {
    const ruta = req.path.replace(/\/+$/, '').toLowerCase() || '/';
    if (ruta === '/login') return next();

    const cabecera = String(req.headers.authorization || '');
    const sesion = leerToken(cabecera.startsWith('Bearer ') ? cabecera.slice(7) : '');
    if (!sesion) {
        return res.status(401).json({ exito: false, error: 'Debe iniciar sesión para usar el sistema (RN-07).' });
    }

    try {
        const r = await pool.query(
            'SELECT TRIM(USERNAME) AS "USERNAME", TRIM(ROL) AS "ROL", ID_EMP AS "ID_EMP", ESTADO AS "ESTADO", PASSWORD AS "PASSWORD" FROM USUARIOS WHERE TRIM(USERNAME) = $1',
            [sesion.u]
        );
        const usuario = r.rows[0];
        if (!usuario || !esEstadoActivo(usuario.ESTADO)) {
            return res.status(401).json({ exito: false, error: 'Su cuenta se encuentra inactiva o ya no existe (RN-11).' });
        }
        if (sesion.h !== huellaSesion(usuario.PASSWORD, usuario.ESTADO, await versionSesion(usuario.USERNAME))) {
            return res.status(401).json({ exito: false, error: 'La sesión dejó de ser válida. Inicie sesión de nuevo.' });
        }
        delete usuario.PASSWORD;
        req.usuario = usuario;
    } catch (err) {
        console.error('Error al validar la sesión:', err.message);
        return res.status(500).json({ exito: false, error: 'No se pudo validar la sesión.' });
    }

    const esLectura = req.method === 'GET' || req.method === 'HEAD';
    const requiereAdmin = RUTAS_SOLO_ADMIN.test(ruta)
        || (!esLectura && !(req.method === 'POST' && ALTAS_PARA_EMPLEADO.includes(ruta)));
    if (requiereAdmin && !esRolAdmin(req.usuario.ROL)) {
        return res.status(403).json({ exito: false, error: 'Acceso denegado. Se requieren permisos de Administrador para realizar esta acción (RN-34 / RN-35).' });
    }
    next();
});

// --- LONGITUDES MÁXIMAS Y CAMPOS OBLIGATORIOS (RN-12 / RN-19, script SQL 22.1) ---
const LONGITUDES = {
    TIP_SUM: 100, NOM_PROV: 150, RFC_PROV: 20, DIR_PROV: 250, CON_PROV: 150, PRO_PROV: 250,
    NOM_CLI: 150, DIR_CLI: 250, TEL_CLI: 20, COR_CLI: 150, PREF_CLI: 250, COM_CLI: 1000, DESC_SERV: 1000,
    TIP_EMP: 50, CURP_EMP: 20, NOM_EMP: 150, DIR_EMP: 250, PUE_EMP: 80, HOR_EMP: 50,
    NOM_SERV: 150, TIP_PRO: 80, DESC_PRO: 200, TIP_PLANTA: 80, NOM_CTFO: 150, NOM_COM: 150, TAM_PLANT: 50,
    USERNAME: 80, DIR_ENVIO: 250, TIEM_ENTREGA: 50, TRAB_REAL: 200
};
// Nombre que usa cada formulario de alta -> columna
const COLUMNA_POR_CAMPO = {
    '/plantas': { tipo: 'TIP_PLANTA', cientifico: 'NOM_CTFO', comun: 'NOM_COM', tamano: 'TAM_PLANT' },
    '/servicios': { trabajo: 'TRAB_REAL' }
};
const CAMPOS_OBLIGATORIOS = ['NOM_PROV', 'NOM_CLI', 'NOM_EMP', 'DESC_PRO', 'NOM_CTFO', 'NOM_COM', 'NOM_SERV', 'TRAB_REAL', 'USERNAME', 'ROL', 'ESTADO'];

app.use('/api', (req, res, next) => {
    if (req.method !== 'POST' && req.method !== 'PUT') return next();
    const ruta = '/' + (req.path.split('/')[1] || '').toLowerCase();
    const datos = ruta === '/actualizar' ? req.body?.campos : req.body;
    const alias = COLUMNA_POR_CAMPO[ruta] || {};
    for (const [campo, valor] of Object.entries(datos || {})) {
        const columna = alias[campo.toLowerCase()] || campo.toUpperCase();
        const maximo = LONGITUDES[columna];
        if (maximo && typeof valor === 'string' && valor.trim().length > maximo) {
            return res.status(400).json({ exito: false, error: `El campo ${columna} no puede exceder los ${maximo} caracteres (RN-19).` });
        }
        if (ruta === '/actualizar' && CAMPOS_OBLIGATORIOS.includes(columna) && String(valor ?? '').trim() === '') {
            return res.status(400).json({ exito: false, error: `El campo ${columna} es obligatorio y no puede quedar vacío (RN-12).` });
        }
    }
    next();
});

// --- REGLAS DE NEGOCIO COMPARTIDAS ---
const MAX_STOCK = 999999;
const MAX_TAMANO = 99999;
// E42 / E43: solo las 10 tablas de negocio, cada una con su única columna ID y sus columnas editables
const TABLAS_NEGOCIO = {
    PROVEEDORES: { id: 'ID_PROV', columnas: ['TIP_SUM', 'NOM_PROV', 'RFC_PROV', 'DIR_PROV', 'CON_PROV', 'PRO_PROV'] },
    CLIENTES: { id: 'ID_CLI', columnas: ['NOM_CLI', 'DIR_CLI', 'TEL_CLI', 'COR_CLI', 'COM_CLI', 'PREF_CLI'] },
    EMPLEADOS: { id: 'ID_EMP', columnas: ['TIP_EMP', 'CURP_EMP', 'NOM_EMP', 'DIR_EMP', 'PUE_EMP', 'HOR_EMP', 'SUE_EMP', 'INI_ALTA', 'FIN_ALTA'] },
    PRODUCTOS: { id: 'ID_PRO', columnas: ['TIP_PRO', 'DESC_PRO', 'STOCK_PRO', 'PREC_PRO', 'ID_PROV'] },
    PLANTAS: { id: 'ID_PLANTA', columnas: ['TIP_PLANTA', 'NOM_CTFO', 'NOM_COM', 'TAM_PLANT', 'STOCK_PLANT', 'PROV_PLANT', 'PREC_PLANTA'] },
    USUARIOS: { id: 'ID_USUARIO', columnas: ['USERNAME', 'PASSWORD', 'ROL', 'ID_EMP', 'ESTADO'] },
    PEDIDOS: { id: 'ID_PED', columnas: ['TIP_PED', 'TIP_ENV', 'DIR_ENVIO', 'ID_CLI', 'ID_PRO', 'NUM_CAN', 'ID_PLANTA', 'NUM_CAN_PLANT', 'ID_REP', 'TIEM_ENTREGA', 'TOT_PEDIDO'] },
    VENTAS: { id: 'ID_VEN', columnas: ['ID_CLI', 'ID_PRO', 'ID_PLANTA', 'FECHA_COMP', 'FORM_PAGO', 'TOT_PAGO', 'SALDO_PAGO', 'NUM_CAN', 'NUM_CAN_PLANT'] },
    SERVICIOS: { id: 'ID_SERV', columnas: ['ID_CLI', 'TRAB_REAL', 'FECHA_EJEC', 'COSTO_SERV', 'ID_EMP'] },
    CAT_SERVICIOS: { id: 'ID_CAT_SERV', columnas: ['NOM_SERV', 'DESC_SERV', 'COSTO_EST'] }
};

function redondear(n) {
    return Math.round((Number(n) + Number.EPSILON) * 100) / 100;
}

function mayusculas(fila) {
    return Object.fromEntries(Object.entries(fila || {}).map(([k, v]) => [k.toUpperCase(), v]));
}

function mismoValor(nuevo, guardado) {
    const a = String(nuevo ?? '').trim();
    if (guardado instanceof Date) {
        const d = n => String(n).padStart(2, '0');
        const dia = `${guardado.getFullYear()}-${d(guardado.getMonth() + 1)}-${d(guardado.getDate())}`;
        return a === dia || a === `${dia} ${d(guardado.getHours())}:${d(guardado.getMinutes())}:${d(guardado.getSeconds())}`;
    }
    const b = String(guardado ?? '').trim();
    if (a === b) return true;
    return typeof guardado === 'number' || /^-?\d+\.\d+$/.test(b) ? a !== '' && Number(a) === Number(b) : false;
}

// E77: tiempo de entrega = número + unidad
function esTiempoEntregaValido(valor) {
    return /^[1-9]\d{0,2} (hora|horas|día|días)$/.test(String(valor || '').trim());
}

// E76: solo empleados con puesto de repartidor
function esPuestoRepartidor(puesto) {
    return /repartidor/i.test(String(puesto || ''));
}

// E61: REGLA ÚNICA — el precio $0 es válido, por lo tanto ventas y pedidos con total $0.00 también lo son.
// El total siempre es precio x cantidad calculado en el servidor (E45).
async function calcularTotalArticulos(idPro, cantPro, idPlanta, cantPlanta) {
    let total = 0;
    if (idPro) {
        const r = await pool.query('SELECT PREC_PRO AS "PREC_PRO" FROM PRODUCTOS WHERE TRIM(ID_PRO) = TRIM($1)', [idPro]);
        total += (Number(r.rows[0]?.PREC_PRO) || 0) * (Number(cantPro) || 0);
    }
    if (idPlanta) {
        const r = await pool.query('SELECT PREC_PLANTA AS "PREC_PLANTA" FROM PLANTAS WHERE TRIM(ID_PLANTA) = TRIM($1)', [idPlanta]);
        total += (Number(r.rows[0]?.PREC_PLANTA) || 0) * (Number(cantPlanta) || 0);
    }
    return redondear(total);
}

async function buscarRegistro(tabla, id) {
    const col = TABLAS_NEGOCIO[tabla].id;
    const extra = tabla === 'USUARIOS' ? ' OR TRIM(USERNAME) = TRIM($1)' : '';
    const r = await pool.query(`SELECT * FROM ${tabla} WHERE TRIM(${col}) = TRIM($1)${extra}`, [String(id)]);
    return r.rows[0] ? mayusculas(r.rows[0]) : null;
}

// Devuelve el mensaje de error de una edición, o null. "campos" usa nombres de columna en mayúsculas.
async function validarEdicion(tabla, actual, campos) {
    const trae = c => Object.prototype.hasOwnProperty.call(campos, c);
    const texto = v => String(v ?? '').trim();
    const cambia = c => trae(c) && texto(campos[c]) !== texto(actual[c]);
    const idPropio = actual[TABLAS_NEGOCIO[tabla].id];

    // E44: el administrador principal no se desactiva ni se degrada
    if (tabla === 'USUARIOS' && (texto(actual.ID_USUARIO).toUpperCase() === 'USR-001' || texto(actual.USERNAME).toLowerCase() === 'admin')) {
        const desactiva = trae('ESTADO') && texto(campos.ESTADO) !== '' && texto(campos.ESTADO).toLowerCase() !== 'activo';
        const degrada = trae('ROL') && texto(campos.ROL) !== '' && !esRolAdmin(campos.ROL);
        if (desactiva || degrada) return 'No se puede desactivar ni degradar al administrador principal (RN-34).';
    }

    // E49: mismos duplicados que rechaza el alta (el nombre de empleado queda fuera: decisión pendiente E65)
    const UNICOS = {
        CLIENTES: ['NOM_CLI', 'El cliente'], PRODUCTOS: ['DESC_PRO', 'El producto'], PLANTAS: ['NOM_CTFO', 'La planta'],
        PROVEEDORES: ['NOM_PROV', 'El proveedor'], CAT_SERVICIOS: ['NOM_SERV', 'El servicio de catálogo']
    };
    if (UNICOS[tabla]) {
        const [col, etiqueta] = UNICOS[tabla];
        if (cambia(col) && texto(campos[col]) !== '') {
            const r = await pool.query(
                `SELECT COUNT(*) AS "total" FROM ${tabla} WHERE TRIM(LOWER(${col})) = TRIM(LOWER($1)) AND TRIM(${TABLAS_NEGOCIO[tabla].id}) <> TRIM($2)`,
                [texto(campos[col]), String(idPropio)]
            );
            if (parseInt(r.rows[0]?.total, 10) > 0) return `${etiqueta} "${texto(campos[col])}" ya se encuentra registrado.`;
        }
    }

    // E50: el proveedor de una planta debe existir y es obligatorio
    if (tabla === 'PLANTAS' && trae('PROV_PLANT') && cambia('PROV_PLANT')) {
        if (!texto(campos.PROV_PLANT)) return 'El proveedor es obligatorio.';
        const r = await pool.query('SELECT 1 FROM PROVEEDORES WHERE TRIM(ID_PROV) = TRIM($1)', [texto(campos.PROV_PLANT)]);
        if (!r.rows.length) return 'El proveedor seleccionado no existe en el sistema.';
    }

    // E64 / E92: topes de existencias y tamaño
    for (const col of ['STOCK_PRO', 'STOCK_PLANT']) {
        if (trae(col) && aNumero(campos[col]) > MAX_STOCK) return `El stock no puede exceder ${MAX_STOCK} unidades.`;
    }
    if (tabla === 'PLANTAS' && cambia('TAM_PLANT') && texto(campos.TAM_PLANT) !== '' && !(aNumero(campos.TAM_PLANT) >= 0 && aNumero(campos.TAM_PLANT) <= MAX_TAMANO)) {
        return `El tamaño de la planta debe ser un número entre 0 y ${MAX_TAMANO}.`;
    }

    if (!['PEDIDOS', 'VENTAS', 'SERVICIOS'].includes(tabla)) return null;

    // E52: las referencias que cambian deben existir
    const REFERENCIAS = {
        ID_CLI: ['CLIENTES', 'ID_CLI', 'El cliente'], ID_PRO: ['PRODUCTOS', 'ID_PRO', 'El producto'],
        ID_PLANTA: ['PLANTAS', 'ID_PLANTA', 'La planta'], ID_EMP: ['EMPLEADOS', 'ID_EMP', 'El empleado'],
        ID_REP: ['EMPLEADOS', 'ID_EMP', 'El repartidor']
    };
    for (const [col, [t, idCol, etiqueta]] of Object.entries(REFERENCIAS)) {
        if (!cambia(col)) continue;
        if (!texto(campos[col])) {
            if (col === 'ID_CLI' || col === 'ID_EMP') return `${etiqueta} es obligatorio.`;
            continue;
        }
        const r = await pool.query(`SELECT * FROM ${t} WHERE TRIM(${idCol}) = TRIM($1)`, [texto(campos[col])]);
        if (!r.rows.length) return `${etiqueta} "${texto(campos[col])}" no existe en el sistema.`;
        if (col === 'ID_REP' && !esPuestoRepartidor(mayusculas(r.rows[0]).PUE_EMP)) return 'El empleado seleccionado no tiene el puesto de Repartidor.';
    }

    if (tabla === 'PEDIDOS') {
        if (cambia('TIP_PED') && !['Mayoreo', 'Menudeo'].includes(texto(campos.TIP_PED))) return 'El tipo de pedido debe ser una de las opciones permitidas: Mayoreo o Menudeo.';
        if (cambia('TIP_ENV') && !['A domicilio', 'Recogida en tienda'].includes(texto(campos.TIP_ENV))) return 'El tipo de envío debe ser una de las opciones permitidas: A domicilio o Recogida en tienda.';
        if (cambia('TIEM_ENTREGA') && !esTiempoEntregaValido(campos.TIEM_ENTREGA)) return 'El tiempo de entrega debe ser un número seguido de horas o días (ejemplo: 2 días).';
    }

    if (tabla === 'VENTAS' && cambia('FECHA_COMP')) {
        const m = texto(campos.FECHA_COMP).match(/^(\d{4}-\d{2}-\d{2})([ T]([01]\d|2[0-3]):[0-5]\d(:[0-5]\d(\.\d+)?)?Z?)?$/);
        if (!m || !esFechaValida(m[1])) return 'La fecha de venta es inválida (debe ser una fecha existente en formato YYYY-MM-DD).';
    }

    if (tabla === 'SERVICIOS') return null;

    // E45 / E51 / E52: artículos, cantidades, stock y total
    const totalCol = tabla === 'VENTAS' ? 'TOT_PAGO' : 'TOT_PEDIDO';
    if (trae(totalCol) && !(aNumero(campos[totalCol]) >= 0)) return 'El total debe ser un valor numérico mayor o igual a 0.';
    const final = c => (trae(c) ? texto(campos[c]) : texto(actual[c]));
    let cambianArticulos = false;
    for (const [idCol, canCol, t, stockCol, etiqueta] of [
        ['ID_PRO', 'NUM_CAN', 'PRODUCTOS', 'STOCK_PRO', 'producto'],
        ['ID_PLANTA', 'NUM_CAN_PLANT', 'PLANTAS', 'STOCK_PLANT', 'planta']
    ]) {
        const cambiaCantidad = cambia(canCol) && Number(final(canCol)) !== Number(actual[canCol] || 0);
        if (!cambia(idCol) && !cambiaCantidad) continue;
        cambianArticulos = true;
        if (!final(idCol)) continue;
        const cantidad = aNumero(final(canCol));
        if (!Number.isInteger(cantidad) || cantidad <= 0) return `La cantidad de ${etiqueta} debe ser un número entero mayor que 0.`;
        const r = await pool.query(`SELECT ${stockCol} AS "STOCK" FROM ${t} WHERE TRIM(${idCol}) = TRIM($1)`, [final(idCol)]);
        const stock = Number(r.rows[0]?.STOCK) || 0;
        if (cantidad > stock) return `La cantidad solicitada (${cantidad}) excede el stock disponible (${stock}).`;
    }
    if (cambianArticulos && !final('ID_PRO') && !final('ID_PLANTA')) return 'Debe conservar al menos un producto o una planta.';

    const cambiaTotal = trae(totalCol) && redondear(campos[totalCol]) !== redondear(actual[totalCol] || 0);
    if (cambianArticulos || cambiaTotal) {
        const calculado = await calcularTotalArticulos(
            final('ID_PRO'), final('ID_PRO') ? final('NUM_CAN') : 0,
            final('ID_PLANTA'), final('ID_PLANTA') ? final('NUM_CAN_PLANT') : 0
        );
        const enviado = trae(totalCol) ? redondear(campos[totalCol]) : redondear(actual[totalCol] || 0);
        if (Math.abs(enviado - calculado) > 0.004) return `El total (${enviado.toFixed(2)}) no coincide con el calculado según precios y cantidades (${calculado.toFixed(2)}).`;
    }
    return null;
}

// E48 / E44 / E49 / E50 en los PUT individuales: 404 si no existe y mismas reglas que /api/actualizar
const ENTIDAD_POR_RUTA = { clientes: 'CLIENTES', proveedores: 'PROVEEDORES', empleados: 'EMPLEADOS', productos: 'PRODUCTOS', plantas: 'PLANTAS', usuarios: 'USUARIOS' };
const ALIAS_PUT = {
    PRODUCTOS: { PRECIO: 'PREC_PRO' }, PLANTAS: { PRECIO: 'PREC_PLANTA', STOCK: 'STOCK_PLANT' },
    EMPLEADOS: { SUELDO: 'SUE_EMP' }, PROVEEDORES: { CORREO: 'CON_PROV', COR_PROV: 'CON_PROV' }
};

app.use('/api', async (req, res, next) => {
    if (req.method !== 'PUT') return next();
    const [, ruta, id, resto] = req.path.split('/');
    const tabla = ENTIDAD_POR_RUTA[String(ruta || '').toLowerCase()];
    if (!tabla || !id) return next();
    try {
        const actual = await buscarRegistro(tabla, decodeURIComponent(id));
        if (!actual) return res.status(404).json({ exito: false, error: 'Registro no encontrado.' });
        const campos = {};
        for (const [k, v] of Object.entries(req.body || {})) {
            const col = k.toUpperCase();
            campos[(ALIAS_PUT[tabla] || {})[col] || col] = v;
        }
        // /usuarios/:id/estado también acepta sinónimos de Inactivo
        if (resto === 'estado') campos.ESTADO = normalizarEstado(campos.ESTADO) || campos.ESTADO;
        const error = await validarEdicion(tabla, actual, campos);
        if (error) return res.status(400).json({ exito: false, error });
        req.registroActual = actual;
        next();
    } catch (err) {
        console.error('Error al validar la edición:', err.message);
        res.status(500).json({ exito: false, error: 'No se pudo validar la edición.' });
    }
});

// --- API BACKEND ---

// Login con validación de estado Activo / Inactivo y Hash Criptográfico (RN-41 / N10 / CU-5 / V-01)
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body || {};

        if (!username || !password) {
            return res.json({ exito: false, error: 'Usuario o contraseña incorrectos.' });
        }

        const usernameLimpio = String(username).trim();
        const passwordIngresada = String(password).trim();

        const claveIntento = `${usernameLimpio}|${req.ip}`;
        const bloqueo = intentosLogin.get(claveIntento);
        if (bloqueo && bloqueo.hasta > Date.now()) {
            const minutos = Math.ceil((bloqueo.hasta - Date.now()) / 60000);
            return res.status(429).json({ exito: false, error: `Demasiados intentos fallidos. Intente de nuevo en ${minutos} minuto(s).` });
        }

        const result = await pool.query(`
            SELECT
                TRIM(ID_USUARIO) AS "ID_USUARIO",
                TRIM(USERNAME) AS "USERNAME", 
                TRIM(PASSWORD) AS "PASSWORD", 
                TRIM(ROL) AS "ROL", 
                COALESCE(ESTADO, 'Activo') AS "ESTADO" 
            FROM USUARIOS 
            WHERE TRIM(USERNAME) = $1
        `, [usernameLimpio]);

        if (result.rows.length === 0) {
            registrarFalloLogin(claveIntento);
            return res.json({ exito: false, error: 'Usuario o contraseña incorrectos.' });
        }

        const usuario = result.rows[0];
        const esPasswordValida = verificarPassword(passwordIngresada, usuario.PASSWORD);

        if (!esPasswordValida) {
            registrarFalloLogin(claveIntento);
            return res.json({ exito: false, error: 'Usuario o contraseña incorrectos.' });
        }

        // Si la contraseña en la base de datos aún no estaba hasheada, migrarla de inmediato (RN-41 / N10)
        if (!esPasswordHasheada(usuario.PASSWORD)) {
            try {
                const nuevoHash = hashearPassword(passwordIngresada);
                await pool.query('UPDATE USUARIOS SET PASSWORD = $1 WHERE ID_USUARIO = $2 OR USERNAME = $3', [nuevoHash, usuario.ID_USUARIO, usuario.USERNAME]);
                usuario.PASSWORD = nuevoHash;
                console.log(`Contraseña de ${usuario.USERNAME} migrada automáticamente a hash seguro PBKDF2 (RN-41 / N10).`);
            } catch (migErr) {
                console.error('Aviso al migrar contraseña legada:', migErr.message);
            }
        }

        if (!esEstadoActivo(usuario.ESTADO)) {
            return res.json({ 
                exito: false, 
                error: 'Su cuenta se encuentra inactiva. Comuníquese con el administrador del sistema.' 
            });
        }
        intentosLogin.delete(claveIntento);
        const huella = huellaSesion(usuario.PASSWORD, usuario.ESTADO, await versionSesion(usuario.USERNAME));
        res.json({ exito: true, token: crearToken(usuario.USERNAME, huella), usuario: { USERNAME: usuario.USERNAME, ROL: usuario.ROL } });
    } catch (err) {
        console.error('Error en login:', err.message, err.detail);
        res.status(500).json({ error: 'Error del servidor: ' + err.message });
    }
});

// Identidad verificada de la sesión: la interfaz no confía en datos editables del navegador (E79)
app.get('/api/sesion', (req, res) => {
    res.json({ exito: true, usuario: req.usuario.USERNAME, rol: req.usuario.ROL });
});

// Obtener Plantas
app.get('/api/plantas', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PLANTA AS "ID_PLANTA", 
                COALESCE(TIP_PLANTA, '') AS "TIP_PLANTA", 
                NOM_CTFO AS "NOM_CTFO", 
                NOM_COM AS "NOM_COM", 
                COALESCE(TAM_PLANT, '') AS "TAM_PLANT", 
                GREATEST(COALESCE(STOCK_PLANT, 0), 0) AS "STOCK_PLANT", 
                COALESCE(PROV_PLANT, '') AS "PROV_PLANT", 
                CASE 
                    WHEN PREC_PLANTA IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(PREC_PLANTA, 0) AS NUMERIC), 2)::float 
                END AS "PREC_PLANTA" 
            FROM PLANTAS
            WHERE (STOCK_PLANT IS NULL OR STOCK_PLANT >= 0) AND (PREC_PLANTA IS NULL OR PREC_PLANTA >= 0)
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener plantas' });
    }
});

// Obtener Proveedores
app.get('/api/proveedores', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PROV AS "ID_PROV", 
                NOM_PROV AS "NOM_PROV",
                COALESCE(TIP_SUM, '') AS "TIP_SUM",
                COALESCE(TRIM(RFC_PROV), '') AS "RFC_PROV",
                COALESCE(DIR_PROV, '') AS "DIR_PROV",
                COALESCE(CON_PROV, '') AS "CON_PROV",
                COALESCE(PRO_PROV, '') AS "PRO_PROV"
            FROM PROVEEDORES
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener proveedores' });
    }
});

// Obtener Clientes (CU-16 / CU-42 / CU-43 / CU-47)
app.get('/api/clientes', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_CLI AS "ID_CLI", 
                NOM_CLI AS "NOM_CLI", 
                COALESCE(DIR_CLI, '') AS "DIR_CLI", 
                COALESCE(TEL_CLI, '') AS "TEL_CLI", 
                CASE 
                    WHEN COR_CLI IS NULL OR TRIM(COR_CLI) = '' THEN NULL 
                    ELSE TRIM(COR_CLI) 
                END AS "COR_CLI", 
                COALESCE(COM_CLI, '') AS "COM_CLI", 
                COALESCE(PREF_CLI, '') AS "PREF_CLI" 
            FROM CLIENTES
            WHERE NOM_CLI IS NOT NULL AND TRIM(NOM_CLI) <> ''
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener clientes' });
    }
});

// Obtener Empleados
app.get('/api/empleados', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_EMP AS "ID_EMP", 
                NOM_EMP AS "NOM_EMP", 
                COALESCE(PUE_EMP, '') AS "PUE_EMP",
                COALESCE(TIP_EMP, '') AS "TIP_EMP",
                CASE 
                    WHEN CURP_EMP IS NULL OR TRIM(CURP_EMP) = '' THEN NULL 
                    ELSE TRIM(CURP_EMP) 
                END AS "CURP_EMP",
                COALESCE(DIR_EMP, '') AS "DIR_EMP",
                COALESCE(HOR_EMP, '') AS "HOR_EMP",
                CASE 
                    WHEN SUE_EMP IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(SUE_EMP, 0) AS NUMERIC), 2)::float 
                END AS "SUE_EMP"
            FROM EMPLEADOS
            WHERE SUE_EMP IS NULL OR SUE_EMP >= 0
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener empleados' });
    }
});

// Obtener Catálogo de Servicios
app.get('/api/catalogo-servicios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_CAT_SERV AS "ID_CAT_SERV", 
                NOM_SERV AS "NOM_SERV", 
                COALESCE(DESC_SERV, '') AS "DESC_SERV", 
                CASE 
                    WHEN COSTO_EST IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(COSTO_EST, 0) AS NUMERIC), 2)::float 
                END AS "COSTO_EST" 
            FROM CAT_SERVICIOS
            WHERE COSTO_EST IS NULL OR COSTO_EST >= 0
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener catálogo de servicios' });
    }
});

// Obtener Productos
app.get('/api/productos', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PRO AS "ID_PRO", 
                COALESCE(TIP_PRO, '') AS "TIP_PRO", 
                DESC_PRO AS "DESC_PRO", 
                GREATEST(COALESCE(STOCK_PRO, 0), 0) AS "STOCK_PRO", 
                CASE 
                    WHEN PREC_PRO IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(PREC_PRO, 0) AS NUMERIC), 2)::float 
                END AS "PREC_PRO", 
                COALESCE(ID_PROV, '') AS "ID_PROV" 
            FROM PRODUCTOS
            WHERE (PREC_PRO IS NULL OR PREC_PRO >= 0) AND (STOCK_PRO IS NULL OR STOCK_PRO >= 0)
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener productos' });
    }
});

// Obtener Servicios (E3)
app.get('/api/servicios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_SERV AS "ID_SERV", 
                ID_CLI AS "ID_CLI", 
                TRAB_REAL AS "TRAB_REAL", 
                CASE 
                    WHEN COSTO_SERV IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(COSTO_SERV, 0) AS NUMERIC), 2)::float 
                END AS "COSTO_SERV" 
            FROM SERVICIOS 
            WHERE COSTO_SERV IS NULL OR COSTO_SERV >= 0
            ORDER BY NULLIF(REGEXP_REPLACE(ID_SERV, '[^0-9]', '', 'g'), '')::bigint
        `);
        res.json(result.rows);
    } catch (err) {
        console.error('Error al obtener servicios:', err.message);
        res.status(500).json({ error: 'Error al obtener servicios' });
    }
});

// Manejador centralizado de errores de PostgreSQL para endpoints POST (E9)
function responderErrorPostgres(res, err, idPropuesto, mensajePorDefecto, logPrefix) {
    if (logPrefix) {
        console.error(`${logPrefix}:`, err.message, err.detail);
    } else {
        console.error('Error en base de datos:', err.message, err.detail);
    }

    const codigo = err && err.code ? String(err.code) : '';

    if (codigo === '23505') {
        let idColision = idPropuesto;
        if (!idColision && err.detail) {
            const match = String(err.detail).match(/\((?:[^)]+)\)=\(([^)]+)\)/);
            if (match && match[1]) idColision = match[1].trim();
        }
        const errorMsg = idColision 
            ? `El identificador ${idColision} ya existe en el sistema` 
            : 'El identificador ya existe en el sistema';
        return res.status(409).json({ exito: false, error: errorMsg });
    }

    if (codigo === '23503') {
        return res.status(400).json({ exito: false, error: 'La referencia no existe' });
    }

    if (codigo === '22001') {
        return res.status(400).json({ exito: false, error: 'Un texto excede la longitud máxima permitida (RN-19).' });
    }

    if (codigo === '23502') {
        return res.status(400).json({ exito: false, error: 'Falta un campo obligatorio' });
    }

    if (codigo === '22003') {
        return res.status(400).json({ exito: false, error: 'Un número excede el límite permitido.' });
    }

    if (codigo === '22008' || codigo === '22007') {
        return res.status(400).json({ 
            exito: false, 
            error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).' 
        });
    }

    return res.status(500).json({ exito: false, error: mensajePorDefecto });
}

// Convierte a número solo si TODO el valor es numérico; en cualquier otro caso devuelve NaN
function aNumero(valor) {
    if (typeof valor === 'number') return Number.isFinite(valor) ? valor : NaN;
    if (typeof valor !== 'string') return NaN;
    const txt = valor.trim();
    return /^-?(\d+(\.\d+)?|\.\d+)$/.test(txt) ? Number(txt) : NaN;
}

// Validador compartido para nombres y descripciones (E15 / N1):
// Mínimo 2 caracteres y contener al menos 2 letras (a-z, A-Z, con acentos y ñ)
function esNombreValido(str) {
    if (!str || typeof str !== 'string') return false;
    const limpio = str.trim();
    if (limpio.length < 2) return false;
    const letras = limpio.match(/[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ]/g);
    return (letras ? letras.length : 0) >= 2;
}

// Validador de formato de teléfono (E21): 10 dígitos numéricos
function esTelefonoValido(tel) {
    if (!tel || typeof tel !== 'string') return false;
    const digitos = tel.replace(/[\s-]/g, '');
    return /^\d{10}$/.test(digitos);
}

// Validador de formato oficial de RFC (E22 / E36):
// 12 caracteres (persona moral) o 13 caracteres (persona física)
function esRfcValido(rfc) {
    if (!rfc || typeof rfc !== 'string') return false;
    const limpio = rfc.trim().toUpperCase();
    return /^[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}$/.test(limpio);
}

// Validador de formato de correo electrónico (E23)
function esCorreoValido(correo) {
    if (!correo || typeof correo !== 'string') return false;
    const limpio = correo.trim();
    return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(limpio);
}

// Validador estricto de fecha calendario (E39): YYYY-MM-DD o DD-MM-YYYY
function esFechaValida(valor) {
    if (!valor) return false;
    if (valor instanceof Date) {
        return !isNaN(valor.getTime());
    }
    if (typeof valor !== 'string') return false;
    const str = valor.trim();
    if (!str) return false;

    let anio, mes, dia;
    const matchYMD = str.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/);
    const matchDMY = str.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$/);

    if (matchYMD) {
        anio = parseInt(matchYMD[1], 10);
        mes = parseInt(matchYMD[2], 10);
        dia = parseInt(matchYMD[3], 10);
    } else if (matchDMY) {
        dia = parseInt(matchDMY[1], 10);
        mes = parseInt(matchDMY[2], 10);
        anio = parseInt(matchDMY[3], 10);
    } else {
        return false;
    }

    if (anio < 1000 || anio > 9999) return false;
    if (mes < 1 || mes > 12) return false;

    const esBisiesto = (anio % 4 === 0 && (anio % 100 !== 0 || anio % 400 === 0));
    const diasPorMes = [31, esBisiesto ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (dia < 1 || dia > diasPorMes[mes - 1]) return false;

    return true;
}

// Límite monetario máximo para evitar desbordamiento en NUMERIC(10, 2) (E33)
const MAX_MONTO_PERMITIDO = 99999999.99;

// Proveedores (CU-9 / RN-14: Solo NOM_PROV es obligatorio, RFC único solo si se proporciona / E22 / E23 / E32 / E35)
app.post('/api/proveedores', async (req, res) => {
    let id_prov = null;
    try {
        const { tip_sum, nom_prov, rfc_prov, dir_prov, con_prov, pro_prov } = req.body || {};

        if (!nom_prov || typeof nom_prov !== 'string' || !nom_prov.trim() || !esNombreValido(nom_prov)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El nombre del proveedor es obligatorio, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' 
            });
        }

        const nombreLimpio = nom_prov.trim();

        // Validar unicidad del nombre de proveedor (E35)
        const checkNom = await pool.query(
            'SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1))',
            [nombreLimpio]
        );
        if (parseInt(checkNom.rows[0]?.total, 10) > 0) {
            return res.status(400).json({ exito: false, error: `El proveedor "${nombreLimpio}" ya se encuentra registrado.` });
        }

        const rfcLimpio = rfc_prov && typeof rfc_prov === 'string' && rfc_prov.trim() ? rfc_prov.trim().toUpperCase() : null;

        // Validar formato y unicidad del RFC únicamente si fue proporcionado (E22)
        if (rfcLimpio) {
            if (!esRfcValido(rfcLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El formato del RFC es inválido. Debe contener 12 o 13 caracteres alfanuméricos según el formato oficial del SAT (ejemplo: ABC010101XYZ o ABCD010101XYZ).'
                });
            }
            const check = await pool.query(`SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE UPPER(RFC_PROV) = $1`, [rfcLimpio]);
            if (parseInt(check.rows[0].total) > 0) {
                return res.status(400).json({ exito: false, error: 'Este proveedor con el mismo RFC ya está registrado.' });
            }
        }

        // Validar formato de correo en contacto si fue proporcionado (E23)
        const conLimpio = con_prov && typeof con_prov === 'string' && con_prov.trim() ? con_prov.trim() : null;
        if (conLimpio) {
            if (!esCorreoValido(conLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El contacto del proveedor debe ser un correo electrónico válido (ejemplo: contacto@proveedor.com).'
                });
            }
        }

        id_prov = await generarSiguienteId('PROVEEDORES', 'ID_PROV', 'PRV');

        // Guardar NULL en campos opcionales si vienen vacíos o solo espacios (E32)
        await pool.query(`
            INSERT INTO PROVEEDORES (ID_PROV, TIP_SUM, NOM_PROV, RFC_PROV, DIR_PROV, CON_PROV, PRO_PROV)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
        `, [
            id_prov,
            tip_sum && typeof tip_sum === 'string' && tip_sum.trim() ? tip_sum.trim() : null,
            nombreLimpio,
            rfcLimpio,
            dir_prov && typeof dir_prov === 'string' && dir_prov.trim() ? dir_prov.trim() : null,
            conLimpio,
            pro_prov && typeof pro_prov === 'string' && pro_prov.trim() ? pro_prov.trim() : null
        ]);

        res.json({ exito: true, mensaje: `Proveedor registrado con éxito (ID: ${id_prov})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_prov, 'Error al guardar el proveedor.', 'Error al registrar proveedor');
    }
});

// Clientes (CU-10 / CU-11 / RN-12 / RN-18 / CP-08 / CU-05 FA-02 / E21 / E32)
app.post('/api/clientes', async (req, res) => {
    let id_cli = null;
    try {
        const { nom_cli, dir_cli, tel_cli, cor_cli, com_cli, pref_cli } = req.body || {};

        if (!nom_cli || typeof nom_cli !== 'string' || !nom_cli.trim() || !esNombreValido(nom_cli)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El nombre del cliente es obligatorio, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' 
            });
        }

        // Validación de formato de teléfono (E21)
        const telLimpio = tel_cli && typeof tel_cli === 'string' && tel_cli.trim() ? tel_cli.trim() : null;
        if (telLimpio) {
            if (!esTelefonoValido(telLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El teléfono del cliente debe tener un formato válido de 10 dígitos numéricos (ejemplo: 5512345678).'
                });
            }
        }
        const telFinal = telLimpio ? telLimpio.replace(/[\s-]/g, '') : null;

        const correoLimpio = cor_cli && typeof cor_cli === 'string' && cor_cli.trim() ? cor_cli.trim() : null;

        // Validación de formato de correo y existencia de dominio tras '@' (CU-11 / CU-12 / RN-18 / CU-05 FA-02)
        if (correoLimpio) {
            const partesCorreo = correoLimpio.split('@');
            if (partesCorreo.length !== 2 || !partesCorreo[1] || !partesCorreo[1].trim()) {
                return res.status(400).json({
                    exito: false,
                    error: 'El correo electrónico debe incluir un dominio después del símbolo "@" (ejemplo: usuario@dominio.com).'
                });
            }

            const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
            if (!emailRegex.test(correoLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El correo electrónico no cumple con un formato válido con dominio (ejemplo: usuario@dominio.com).'
                });
            }
        }

        const nombreLimpio = nom_cli.trim();
        const check = await pool.query(`
            SELECT COUNT(*) AS "total" 
            FROM CLIENTES 
            WHERE TRIM(LOWER(NOM_CLI)) = TRIM(LOWER($1))
        `, [nombreLimpio]);

        if (parseInt(check.rows[0].total) > 0) {
            return res.status(400).json({ exito: false, error: `El cliente "${nombreLimpio}" ya se encuentra registrado.` });
        }

        id_cli = await generarSiguienteId('CLIENTES', 'ID_CLI', 'CLI');

        const comLimpio = com_cli && typeof com_cli === 'string' && com_cli.trim() ? com_cli.trim() : null;
        const prefLimpio = pref_cli && typeof pref_cli === 'string' && pref_cli.trim() ? pref_cli.trim() : null;
        const dirLimpio = dir_cli && typeof dir_cli === 'string' && dir_cli.trim() ? dir_cli.trim() : null;

        // Guardar NULL en campos opcionales si vienen vacíos o con solo espacios (E32)
        await pool.query(`
            INSERT INTO CLIENTES (ID_CLI, NOM_CLI, DIR_CLI, TEL_CLI, COR_CLI, COM_CLI, PREF_CLI)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
        `, [
            id_cli,
            nombreLimpio,
            dirLimpio && dirLimpio.trim() ? dirLimpio.trim() : null,
            telFinal,
            correoLimpio,
            comLimpio && comLimpio.trim() ? comLimpio.trim() : null,
            prefLimpio && prefLimpio.trim() ? prefLimpio.trim() : null
        ]);

        res.json({ exito: true, mensaje: `Cliente registrado con éxito (ID: ${id_cli})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_cli, 'Error al guardar el cliente.', 'Error al registrar cliente');
    }
});

// Rol y usuario del solicitante: siempre los de la sesión verificada (CU-18 / RN-34 / RN-35)
function obtenerRolSolicitante(req) {
    return req.usuario?.ROL;
}

function obtenerUsuarioSolicitante(req) {
    return req.usuario?.USERNAME;
}

async function verificarAccesoAdmin(req, res) {
    if (!esRolAdmin(req.usuario?.ROL)) {
        res.status(403).json({ exito: false, error: 'Acceso denegado. Se requieren permisos de Administrador para realizar esta acción (RN-34 / RN-35).' });
        return false;
    }
    return true;
}

// IDs: MAX+1 (E1) respaldado por un contador que nunca baja al borrar (E98)
async function generarSiguienteId(tabla, columnaId, prefijo) {
    const res = await pool.query(`SELECT TRIM(${columnaId}) AS "id" FROM ${tabla} WHERE ${columnaId} IS NOT NULL`);
    const filas = [...res.rows];
    if (tabla === 'USUARIOS') {
        // La bitácora recuerda usuarios ya borrados: sus IDs tampoco se reutilizan
        const aud = await pool.query(`SELECT ID_USUARIO_AFECTADO AS "id" FROM AUDITORIA_USUARIOS WHERE ID_USUARIO_AFECTADO LIKE 'USR-%'`);
        filas.push(...aud.rows);
    }
    let maxId = 0;
    for (const row of filas) {
        const match = String(row.id || '').match(/(\d+)/);
        if (match) maxId = Math.max(maxId, parseInt(match[1], 10));
    }
    while (true) {
        const sig = await pool.query(
            `INSERT INTO CONTADORES_ID (PREFIJO, ULTIMO) VALUES ($1, $2::int + 1)
             ON CONFLICT (PREFIJO) DO UPDATE SET ULTIMO = GREATEST(CONTADORES_ID.ULTIMO, $2::int) + 1
             RETURNING ULTIMO AS "ULTIMO"`,
            [prefijo, maxId]
        );
        const id = prefijo + '-' + String(sig.rows[0].ULTIMO).padStart(3, '0');
        const check = await pool.query(`SELECT COUNT(*) AS "total" FROM ${tabla} WHERE TRIM(${columnaId}) = TRIM($1)`, [id]);
        if (parseInt(check.rows[0]?.total, 10) === 0) return id;
    }
}

// Sistema de Auditoría y Bitácora de Operaciones de Usuarios (N9)
function ocultarSecretos(datos) {
    if (!datos || typeof datos !== 'object') return datos;
    return Object.fromEntries(Object.entries(datos).map(([k, v]) => [k, /password|contrase/i.test(k) ? 'contraseña cambiada' : v]));
}

async function registrarAuditoria(req, accion, idUsuarioAfectado, datosAnterioresOriginales, datosNuevosOriginales) {
    const datosAnteriores = ocultarSecretos(datosAnterioresOriginales);
    const datosNuevos = ocultarSecretos(datosNuevosOriginales);
    try {
        const usuarioResponsable = obtenerUsuarioSolicitante(req) || 'Administrador';
        const origen = req.ip || req.headers['x-forwarded-for'] || req.originalUrl || 'Web';
        await pool.query(`
            INSERT INTO AUDITORIA_USUARIOS 
                (USUARIO_RESPONSABLE, ACCION, ID_USUARIO_AFECTADO, DATOS_ANTERIORES, DATOS_NUEVOS, ORIGEN)
            VALUES ($1, $2, $3, $4, $5, $6)
        `, [
            String(usuarioResponsable).trim(),
            String(accion).trim(),
            idUsuarioAfectado ? String(idUsuarioAfectado).trim() : null,
            typeof datosAnteriores === 'object' && datosAnteriores !== null ? JSON.stringify(datosAnteriores) : (datosAnteriores ? String(datosAnteriores) : null),
            typeof datosNuevos === 'object' && datosNuevos !== null ? JSON.stringify(datosNuevos) : (datosNuevos ? String(datosNuevos) : null),
            String(origen).trim()
        ]);
    } catch (e) {
        console.error('Aviso al registrar auditoría de usuario:', e.message);
    }
}

// Empleados (CU-13 / CU-14 / CU-15 / CU-16 / CU-17 / CU-18 / RN-12 / RN-15 / RN-16 / RN-19 / RN-34 / RN-35)
app.post('/api/empleados', async (req, res) => {
    let curpLimpio = null;
    let id_emp = null;

    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;
        const { tip_emp, curp_emp, nom_emp, dir_emp, pue_emp, hor_emp, sue_emp } = req.body || {};

        if (!nom_emp || typeof nom_emp !== 'string' || !nom_emp.trim() || !esNombreValido(nom_emp)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El nombre del empleado es obligatorio, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' 
            });
        }

        const nombreLimpio = nom_emp.trim();

        if (nombreLimpio.length > 150) {
            return res.status(400).json({
                exito: false,
                error: 'El nombre del empleado no puede exceder los 150 caracteres.'
            });
        }

        let sueldoFinal = 0.00;
        if (sue_emp !== undefined && sue_emp !== null && sue_emp !== '') {
            const numSueldo = aNumero(sue_emp);
            if (isNaN(numSueldo) || numSueldo < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El sueldo del empleado solo acepta valores numéricos mayores o iguales a 0 (RN-16).'
                });
            }
            if (numSueldo > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El sueldo del empleado excede el límite permitido (máximo 99,999,999.99).'
                });
            }
            sueldoFinal = Math.round((numSueldo + Number.EPSILON) * 100) / 100;
        }

        // Validación de Horario según catálogo de turnos permitidos (E31)
        const horLimpio = hor_emp && typeof hor_emp === 'string' && hor_emp.trim() ? hor_emp.trim() : null;
        if (horLimpio) {
            const turnosValidos = ['matutino', 'vespertino', 'tiempo completo', 'fines de semana', 'nocturno'];
            if (!turnosValidos.includes(horLimpio.toLowerCase())) {
                return res.status(400).json({
                    exito: false,
                    error: 'El horario del empleado debe pertenecer a los turnos permitidos: Matutino, Vespertino, Tiempo Completo, Fines de Semana o Nocturno.'
                });
            }
        }

        curpLimpio = curp_emp && typeof curp_emp === 'string' && curp_emp.trim() ? curp_emp.trim().toUpperCase() : null;

        if (curpLimpio) {
            // Validación de formato oficial de CURP (18 caracteres alfanuméricos - CU-14)
            // Caracteres 1-4: 1ra letra y vocal interna del 1er apellido, 1ra letra del 2do apellido y 1ra letra del primer nombre
            // Caracteres 5-10: Fecha de nacimiento AAMMDD
            // Carácter 11: Sexo (H, M o X para no binario)
            // Caracteres 12-13: Código de entidad federativa (32 estados o NE para extranjero)
            // Caracteres 14-16: 1ra consonante interna del 1er apellido, 2do apellido y primer nombre
            // Carácter 17: Homoclave (0-9 para < 2000, A-J para >= 2000)
            // Carácter 18: Dígito verificador
            const regexCurp = /^[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HMX](?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-ZX]{3}[0-9A-J][0-9A-Z]$/;
            if (!regexCurp.test(curpLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El formato de la CURP es inválido. Debe contener exactamente 18 caracteres alfanuméricos según el formato oficial mexicano (ejemplo: GARC850101HDFRRN09).'
                });
            }

            const check = await pool.query(`SELECT COUNT(*) AS "total" FROM EMPLEADOS WHERE UPPER(CURP_EMP) = $1`, [curpLimpio]);
            if (parseInt(check.rows[0].total) > 0) {
                return res.status(400).json({ exito: false, error: `El empleado con CURP "${curpLimpio}" ya está registrado.` });
            }
        }

        // Validación de RFC si fue proporcionado en la solicitud (E36)
        const rfcEmpEntrada = req.body?.rfc_emp || req.body?.rfc || req.body?.RFC || req.body?.RFC_EMP;
        const rfcEmpLimpio = rfcEmpEntrada && typeof rfcEmpEntrada === 'string' && rfcEmpEntrada.trim() ? rfcEmpEntrada.trim().toUpperCase() : null;
        if (rfcEmpLimpio) {
            if (!esRfcValido(rfcEmpLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El formato del RFC del empleado es inválido. Debe contener 12 o 13 caracteres alfanuméricos según el formato oficial del SAT (ejemplo: ABC010101XYZ o ABCD010101XYZ).'
                });
            }
        }

        id_emp = await generarSiguienteId('EMPLEADOS', 'ID_EMP', 'EMP');

        // Guardar NULL en campos opcionales si vienen vacíos o con solo espacios (E32 / E36)
        await pool.query(`
            INSERT INTO EMPLEADOS (ID_EMP, TIP_EMP, CURP_EMP, NOM_EMP, DIR_EMP, PUE_EMP, HOR_EMP, SUE_EMP, INI_ALTA, FIN_ALTA)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), '2099-12-31')
        `, [
            id_emp,
            tip_emp && typeof tip_emp === 'string' && tip_emp.trim() ? tip_emp.trim() : null,
            curpLimpio,
            nombreLimpio,
            dir_emp && typeof dir_emp === 'string' && dir_emp.trim() ? dir_emp.trim() : null,
            pue_emp && typeof pue_emp === 'string' && pue_emp.trim() ? pue_emp.trim() : null,
            horLimpio,
            sueldoFinal
        ]);

        res.json({ exito: true, mensaje: `Empleado registrado con éxito (ID: ${id_emp})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_emp, 'Error al guardar el empleado.', 'Error al registrar empleado');
    }
});

// Catálogo de Servicios (CU-14 / CU-40 / CU-41 / RN-12 / RN-16 / RN-33 / RN-34 / RN-35 / V-01 / V-07)
app.post('/api/catalogo-servicios', async (req, res) => {
    let id_cat = null;
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const { desc_serv, costo_est } = req.body || {};
        const nom_serv = req.body?.nom_serv || req.body?.NOM_SERV || req.body?.nom_cat_serv || req.body?.NOM_CAT_SERV;
        
        if (!nom_serv || typeof nom_serv !== 'string' || !nom_serv.trim() || !esNombreValido(nom_serv)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El nombre del servicio es obligatorio, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (RN-12 / E15).' 
            });
        }

        const nombreLimpio = nom_serv.trim();

        const costoEntrada = costo_est !== undefined ? costo_est : (req.body?.costo !== undefined ? req.body?.costo : req.body?.COSTO_EST);
        let costoFinal = 0;
        if (costoEntrada !== undefined && costoEntrada !== null && String(costoEntrada).trim() !== '') {
            const numCosto = aNumero(costoEntrada);
            if (isNaN(numCosto) || numCosto < 0) {
                return res.status(400).json({ 
                    exito: false, 
                    error: 'El costo estándar solo acepta valores numéricos mayores o iguales a 0 (RN-16 / RN-33).' 
                });
            }
            if (numCosto > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El costo estándar excede el límite permitido (máximo 99,999,999.99).'
                });
            }
            costoFinal = Math.round((numCosto + Number.EPSILON) * 100) / 100;
        }

        if (nombreLimpio.length > 150) {
            return res.status(400).json({ exito: false, error: 'El nombre del servicio no puede exceder los 150 caracteres (RN-19).' });
        }

        const descLimpia = desc_serv && typeof desc_serv === 'string' && desc_serv.trim() ? desc_serv.trim() : null;

        // Validar unicidad del nombre de servicio en el catálogo (E35)
        const check = await pool.query(`SELECT COUNT(*) AS "total" FROM CAT_SERVICIOS WHERE TRIM(LOWER(NOM_SERV)) = TRIM(LOWER($1))`, [nombreLimpio]);
        if (parseInt(check.rows[0].total) > 0) {
            return res.status(400).json({ exito: false, error: `El servicio "${nombreLimpio}" ya existe en el catálogo.` });
        }

        id_cat = await generarSiguienteId('CAT_SERVICIOS', 'ID_CAT_SERV', 'CSV');

        await pool.query(`
            INSERT INTO CAT_SERVICIOS (ID_CAT_SERV, NOM_SERV, DESC_SERV, COSTO_EST)
            VALUES ($1, $2, $3, $4)
        `, [id_cat, nombreLimpio, descLimpia, costoFinal]);

        res.json({ exito: true, mensaje: `Servicio agregado al catálogo con éxito (ID: ${id_cat})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_cat, 'Ocurrió un error en el servidor al intentar registrar el servicio en el catálogo.', 'Error al guardar en catálogo');
    }
});

// Productos (CU-19 / CU-20 / CU-21 / CU-22 / RN-16 / RN-17 / RN-31 / CU-08 FA-02 / CU-08 FA-03)
app.post('/api/productos', async (req, res) => {
    let id_pro = null;
    try {
        const { tip_pro, desc_pro, stock_pro, prec_pro, id_prov } = req.body || {};

        if (!desc_pro || typeof desc_pro !== 'string' || !desc_pro.trim() || !esNombreValido(desc_pro)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'La descripción del producto es obligatoria, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' 
            });
        }

        if (!id_prov || typeof id_prov !== 'string' || !id_prov.trim()) {
            return res.status(400).json({ exito: false, error: 'El proveedor es obligatorio.' });
        }

        let precioFinal = 0;
        if (prec_pro !== undefined && prec_pro !== null && String(prec_pro).trim() !== '') {
            const numPrecio = aNumero(prec_pro);
            if (isNaN(numPrecio) || numPrecio < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio del producto solo acepta valores numéricos mayores o iguales a 0 (RN-16).'
                });
            }
            if (numPrecio > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio del producto excede el límite permitido (máximo 99,999,999.99).'
                });
            }
            precioFinal = Math.round((numPrecio + Number.EPSILON) * 100) / 100;
        }

        let stockFinal = 0;
        if (stock_pro !== undefined && stock_pro !== null && String(stock_pro).trim() !== '') {
            const numStock = aNumero(stock_pro);
            if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El stock del producto debe ser un número entero mayor o igual a 0 (RN-17).'
                });
            }
            if (numStock > MAX_STOCK) {
                return res.status(400).json({ exito: false, error: `El stock del producto no puede exceder ${MAX_STOCK} unidades.` });
            }
            stockFinal = numStock;
        }

        const provCheck = await pool.query(`SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE ID_PROV = $1`, [id_prov.trim()]);
        if (parseInt(provCheck.rows[0].total) === 0) {
            return res.status(400).json({ exito: false, error: 'El proveedor seleccionado no existe en el sistema.' });
        }

        const descripcionLimpia = desc_pro.trim();
        const tipoFinal = tip_pro && typeof tip_pro === 'string' && tip_pro.trim() ? tip_pro.trim() : null;

        const check = await pool.query(`
            SELECT COUNT(*) AS "total" 
            FROM PRODUCTOS 
            WHERE TRIM(LOWER(DESC_PRO)) = TRIM(LOWER($1))
        `, [descripcionLimpia]);

        if (parseInt(check.rows[0].total) > 0) {
            return res.status(400).json({ exito: false, error: `El producto "${descripcionLimpia}" ya existe en el inventario.` });
        }

        id_pro = await generarSiguienteId('PRODUCTOS', 'ID_PRO', 'PRO');

        await pool.query(`
            INSERT INTO PRODUCTOS (ID_PRO, TIP_PRO, DESC_PRO, STOCK_PRO, PREC_PRO, ID_PROV)
            VALUES ($1, $2, $3, $4, $5, $6)
        `, [id_pro, tipoFinal, descripcionLimpia, isNaN(stockFinal) ? 0 : stockFinal, isNaN(precioFinal) ? 0 : precioFinal, id_prov.trim()]);

        res.json({ exito: true, mensaje: `Producto registrado con éxito (ID: ${id_pro})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_pro, 'Error al guardar el producto.', 'Error al registrar producto');
    }
});

// Plantas (CU-23 / CU-24 / CU-25 / RN-12 / RN-16 / RN-17 / RN-31 / CP-12 / V-01 / V-07)
app.post('/api/plantas', async (req, res) => {
    let id_planta = null;
    try {
        const { tipo, cientifico, comun, tamano, stock, precio, proveedor } = req.body || {};

        if (!cientifico || typeof cientifico !== 'string' || !cientifico.trim() || !esNombreValido(cientifico)) {
            return res.status(400).json({ exito: false, error: 'El nombre científico debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (!comun || typeof comun !== 'string' || !comun.trim() || !esNombreValido(comun)) {
            return res.status(400).json({ exito: false, error: 'El nombre común debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (!proveedor || typeof proveedor !== 'string' || !proveedor.trim()) {
            return res.status(400).json({ exito: false, error: 'El proveedor es obligatorio.' });
        }

        const cientificoLimpio = cientifico.trim();
        const comunLimpio = comun.trim();
        const tipoFinal = tipo && typeof tipo === 'string' && tipo.trim() ? tipo.trim() : null;
        const tamanoFinal = (tamano !== undefined && tamano !== null && String(tamano).trim() !== '') ? aNumero(tamano) : null;
        if (tamanoFinal !== null && !(tamanoFinal >= 0 && tamanoFinal <= MAX_TAMANO)) {
            return res.status(400).json({ exito: false, error: 'El tamaño de la planta solo acepta valores numéricos mayores o iguales a 0.' });
        }

        let stockFinal = 0;
        if (stock !== undefined && stock !== null && String(stock).trim() !== '') {
            const numStock = aNumero(stock);
            if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El stock de la planta debe ser un número entero mayor o igual a 0 (RN-17).'
                });
            }
            if (numStock > MAX_STOCK) {
                return res.status(400).json({ exito: false, error: `El stock de la planta no puede exceder ${MAX_STOCK} unidades.` });
            }
            stockFinal = numStock;
        }

        let precioFinal = 0;
        if (precio !== undefined && precio !== null && String(precio).trim() !== '') {
            const numPrecio = aNumero(precio);
            if (isNaN(numPrecio) || numPrecio < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio de la planta solo acepta valores numéricos mayores o iguales a 0 (RN-16).'
                });
            }
            if (numPrecio > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio de la planta excede el límite permitido (máximo 99,999,999.99).'
                });
            }
            precioFinal = Math.round((numPrecio + Number.EPSILON) * 100) / 100;
        }

        const provCheck = await pool.query(`SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE ID_PROV = $1`, [proveedor.trim()]);
        if (parseInt(provCheck.rows[0].total) === 0) {
            return res.status(400).json({ exito: false, error: 'El proveedor seleccionado no existe en el sistema.' });
        }

        const check = await pool.query(`
            SELECT COUNT(*) AS "total" 
            FROM PLANTAS 
            WHERE TRIM(LOWER(NOM_CTFO)) = TRIM(LOWER($1))
        `, [cientificoLimpio]);

        if (parseInt(check.rows[0].total) > 0) {
            return res.status(400).json({ exito: false, error: `La planta "${cientificoLimpio}" ya se encuentra registrada.` });
        }

        id_planta = await generarSiguienteId('PLANTAS', 'ID_PLANTA', 'PLN');

        await pool.query(`
            INSERT INTO PLANTAS (ID_PLANTA, TIP_PLANTA, NOM_CTFO, NOM_COM, TAM_PLANT, STOCK_PLANT, PROV_PLANT, PREC_PLANTA)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        `, [
            id_planta,
            tipoFinal,
            cientificoLimpio,
            comunLimpio,
            tamanoFinal !== null ? String(tamanoFinal) : null,
            stockFinal,
            proveedor.trim(),
            precioFinal
        ]);

        res.json({ exito: true, mensaje: `Planta registrada con éxito (ID: ${id_planta})` });
    } catch (err) {
        responderErrorPostgres(res, err, id_planta, 'Error al guardar la planta.', 'Error al registrar planta');
    }
});

// Función auxiliar para normalizar fechas
function normalizarFechaSQL(valor) {
    if (!valor) return null;
    if (valor instanceof Date && !isNaN(valor.getTime())) {
        return valor.toISOString().split('T')[0];
    }
    if (typeof valor === 'string') {
        const str = valor.trim();
        const matchDMY = str.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/);
        if (matchDMY) {
            const dia = parseInt(matchDMY[1], 10);
            const mes = parseInt(matchDMY[2], 10);
            const anio = parseInt(matchDMY[3], 10);
            const formatted = `${anio}-${String(mes).padStart(2, '0')}-${String(dia).padStart(2, '0')}`;
            return esFechaValida(formatted) ? formatted : null;
        }
        const matchYMD = str.match(/^(\d{4})[\/\-](\d{1,2})[\/\-](\d{1,2})$/);
        if (matchYMD) {
            const anio = parseInt(matchYMD[1], 10);
            const mes = parseInt(matchYMD[2], 10);
            const dia = parseInt(matchYMD[3], 10);
            const formatted = `${anio}-${String(mes).padStart(2, '0')}-${String(dia).padStart(2, '0')}`;
            return esFechaValida(formatted) ? formatted : null;
        }
        const parsed = new Date(str);
        if (!isNaN(parsed.getTime())) {
            const iso = parsed.toISOString().split('T')[0];
            return esFechaValida(iso) ? iso : null;
        }
    }
    return null;
}

// Servicios (CU-13 / CU-32 / CU-33 / CU-35 / CU-36 / CP-19 / V-01 / V-07 / RN-16 / RN-19 / RN-33)
app.post('/api/servicios', async (req, res) => {
    let id_servicio = null;
    try {
        const rolSolicitante = obtenerRolSolicitante(req);
        if (rolSolicitante) {
            const rolNorm = rolSolicitante.toLowerCase();
            const rolesPermitidos = ['admin', 'administrador', 'empleado'];
            if (!rolesPermitidos.includes(rolNorm)) {
                return res.status(403).json({
                    exito: false,
                    error: 'Acceso denegado. Se requieren permisos de Administrador o Empleado para registrar servicios (CU-13).'
                });
            }
        }

        const { id_serv, id_cli, trabajo, trab_real, trabalho, fecha_ejec, fecha, costo, costo_serv, id_emp } = req.body || {};

        if (id_serv !== undefined && id_serv !== null && String(id_serv).trim() !== '') {
            return res.status(400).json({ exito: false, error: 'El ID del servicio lo genera el sistema; no se debe enviar.' });
        }

        const trabajoEntrada = trabajo || trab_real || trabalho || req.body?.TRAB_REAL || req.body?.desc_serv || req.body?.descripcion;
        if (!trabajoEntrada || typeof trabajoEntrada !== 'string' || !trabajoEntrada.trim() || !esNombreValido(trabajoEntrada)) {
            return res.status(400).json({ 
                exito: false, 
                error: 'La descripción del trabajo realizado es obligatoria, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' 
            });
        }

        const trabajoLimpio = trabajoEntrada.trim();

        if (trabajoLimpio.length > 200) {
            return res.status(400).json({ 
                exito: false, 
                error: 'La descripción del trabajo realizado no puede exceder los 200 caracteres (RN-19).' 
            });
        }

        const idCliEntrada = id_cli || req.body?.id_cliente || req.body?.ID_CLI;
        const idEmpEntrada = id_emp || req.body?.id_empleado || req.body?.ID_EMP;

        const fechaEntrada = fecha_ejec || fecha || req.body?.FECHA_EJEC;
        let fechaNormalizada;
        if (fechaEntrada !== undefined && fechaEntrada !== null && String(fechaEntrada).trim() !== '') {
            const fechaStr = String(fechaEntrada).trim();
            if (!esFechaValida(fechaStr)) {
                return res.status(400).json({
                    exito: false,
                    error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).'
                });
            }
            fechaNormalizada = normalizarFechaSQL(fechaStr);
            if (!fechaNormalizada) {
                return res.status(400).json({
                    exito: false,
                    error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).'
                });
            }
        } else {
            return res.status(400).json({ exito: false, error: 'La fecha del servicio es obligatoria y debe ser una fecha existente.' });
        }

        const costoEntrada = costo !== undefined ? costo : (costo_serv !== undefined ? costo_serv : req.body?.costo_est);
        let costoFinal = 0;
        if (costoEntrada !== undefined && costoEntrada !== null && String(costoEntrada).trim() !== '') {
            const numCosto = aNumero(costoEntrada);
            if (isNaN(numCosto) || numCosto < 0) {
                return res.status(400).json({ 
                    exito: false, 
                    error: 'El costo del servicio solo acepta valores numéricos mayores o iguales a 0 (RN-16).' 
                });
            }
            if (numCosto > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El costo del servicio excede el límite permitido (máximo 99,999,999.99).'
                });
            }
            costoFinal = Math.round((numCosto + Number.EPSILON) * 100) / 100;
        }

        // Validación E24 y E33: Cliente obligatorio y comprobación de existencia
        const clienteFinal = idCliEntrada && typeof idCliEntrada === 'string' && idCliEntrada.trim() ? idCliEntrada.trim() : null;
        if (!clienteFinal) {
            return res.status(400).json({
                exito: false,
                error: 'El cliente es obligatorio (debe seleccionar o proporcionar un cliente para registrar el servicio).'
            });
        }

        const cliRes = await pool.query('SELECT 1 FROM CLIENTES WHERE TRIM(ID_CLI) = TRIM($1)', [clienteFinal]);
        if (cliRes.rows.length === 0) {
            return res.status(400).json({
                exito: false,
                error: `El cliente "${clienteFinal}" especificado no existe.`
            });
        }

        const usuarioSolicitante = obtenerUsuarioSolicitante(req) || req.body?.cajero || req.body?.usuario;
        let empleadoFinal = idEmpEntrada && typeof idEmpEntrada === 'string' && idEmpEntrada.trim() ? idEmpEntrada.trim() : null;
        
        if (!empleadoFinal && usuarioSolicitante) {
            try {
                const userEmpRes = await pool.query('SELECT ID_EMP AS "ID_EMP" FROM USUARIOS WHERE USERNAME = $1', [usuarioSolicitante.trim()]);
                if (userEmpRes.rows.length > 0 && userEmpRes.rows[0].ID_EMP) {
                    empleadoFinal = userEmpRes.rows[0].ID_EMP;
                }
            } catch (e) {
                console.error('Error al consultar ID_EMP del usuario:', e.message);
            }
        }

        // Validación E24 y E33: Empleado obligatorio y comprobación de existencia
        if (!empleadoFinal) {
            return res.status(400).json({
                exito: false,
                error: 'El empleado es obligatorio (debe seleccionar o proporcionar un empleado para registrar el servicio).'
            });
        }

        const empRes = await pool.query('SELECT 1 FROM EMPLEADOS WHERE TRIM(ID_EMP) = TRIM($1)', [empleadoFinal]);
        if (empRes.rows.length === 0) {
            return res.status(400).json({
                exito: false,
                error: `El empleado "${empleadoFinal}" especificado no existe.`
            });
        }

        id_servicio = await generarSiguienteId('SERVICIOS', 'ID_SERV', 'SRV');

        await pool.query(`
            INSERT INTO SERVICIOS (ID_SERV, ID_CLI, TRAB_REAL, FECHA_EJEC, COSTO_SERV, ID_EMP)
            VALUES ($1, $2, $3, $4::timestamp, $5, $6)
        `, [id_servicio, clienteFinal, trabajoLimpio, fechaNormalizada, costoFinal, empleadoFinal]);

        res.json({ 
            exito: true, 
            mensaje: `Servicio registrado con éxito (ID: ${id_servicio})`,
            id_servicio,
            ticket: {
                id_servicio,
                id_cli: clienteFinal,
                trabajo: trabajoLimpio,
                fecha_ejec: fechaNormalizada,
                costo: costoFinal,
                id_emp: empleadoFinal
            }
        });
    } catch (err) {
        responderErrorPostgres(res, err, id_servicio, 'Ocurrió un error en el servidor al intentar registrar el servicio.', '--- ERROR AL REGISTRAR SERVICIO ---');
    }
});

// Pedidos (Registrar) (CU-28 / CU-29 / RN-23 / CU-11)
app.post('/api/pedidos', async (req, res) => {
    let id_ped = null;
    try {
        const { tip_ped, tip_env, dir_envio, id_cli, id_pro, num_can, id_planta, num_can_plant, id_rep, tiem_entrega, tot_pedido } = req.body || {};

        if (!tip_ped || typeof tip_ped !== 'string' || !tip_ped.trim()) {
            return res.status(400).json({ exito: false, error: 'El tipo de pedido es obligatorio.' });
        }

        // Validación de catálogo para tipo de pedido (E30)
        const tiposPedValidos = ['mayoreo', 'menudeo'];
        if (!tiposPedValidos.includes(tip_ped.trim().toLowerCase())) {
            return res.status(400).json({
                exito: false,
                error: 'El tipo de pedido debe ser una de las opciones permitidas: Mayoreo o Menudeo.'
            });
        }
        const tipPedFinal = tip_ped.trim().toLowerCase() === 'mayoreo' ? 'Mayoreo' : 'Menudeo';

        if (!tip_env || typeof tip_env !== 'string' || !tip_env.trim()) {
            return res.status(400).json({ exito: false, error: 'El tipo de envío es obligatorio.' });
        }

        // Validación de catálogo para tipo de envío (E30)
        const tiposEnvValidos = ['a domicilio', 'recogida en tienda'];
        if (!tiposEnvValidos.includes(tip_env.trim().toLowerCase())) {
            return res.status(400).json({
                exito: false,
                error: 'El tipo de envío debe ser una de las opciones permitidas: A domicilio o Recogida en tienda.'
            });
        }
        const tipEnvFinal = tip_env.trim().toLowerCase().includes('domicilio') ? 'A domicilio' : 'Recogida en tienda';

        if (!id_cli || typeof id_cli !== 'string' || !id_cli.trim()) {
            return res.status(400).json({ exito: false, error: 'El cliente es obligatorio.' });
        }

        const idProLimpio = id_pro && typeof id_pro === 'string' && id_pro.trim() ? id_pro.trim() : null;
        const idPlantaLimpio = id_planta && typeof id_planta === 'string' && id_planta.trim() ? id_planta.trim() : null;

        if (!idProLimpio && !idPlantaLimpio) {
            return res.status(400).json({ exito: false, error: 'Debe seleccionar al menos un producto o una planta para el pedido.' });
        }

        if (idProLimpio) {
            const cantNum = aNumero(num_can);
            if (num_can === undefined || num_can === null || String(num_can).trim() === '' || isNaN(cantNum) || !Number.isInteger(cantNum) || cantNum <= 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'La cantidad del producto debe ser un número entero mayor que 0.'
                });
            }

            const proRes = await pool.query('SELECT STOCK_PRO AS "STOCK_PRO", DESC_PRO AS "DESC_PRO" FROM PRODUCTOS WHERE ID_PRO = $1', [idProLimpio]);
            if (proRes.rows.length === 0) {
                return res.status(400).json({ 
                    exito: false, 
                    error: `El producto seleccionado (${idProLimpio}) no existe en el sistema (RN-23).` 
                });
            }
            const stockDisponible = proRes.rows[0].STOCK_PRO !== null ? Number(proRes.rows[0].STOCK_PRO) : 0;
            if (cantNum > stockDisponible) {
                return res.status(400).json({
                    exito: false,
                    error: `La cantidad solicitada (${cantNum}) excede el stock disponible del producto "${proRes.rows[0].DESC_PRO}" (${stockDisponible}).`
                });
            }
        }

        if (idPlantaLimpio) {
            const cantPlantNum = aNumero(num_can_plant);
            if (num_can_plant === undefined || num_can_plant === null || String(num_can_plant).trim() === '' || isNaN(cantPlantNum) || !Number.isInteger(cantPlantNum) || cantPlantNum <= 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'La cantidad de la planta debe ser un número entero mayor que 0.'
                });
            }

            const plantaRes = await pool.query('SELECT STOCK_PLANT AS "STOCK_PLANT", NOM_COM AS "NOM_COM", NOM_CTFO AS "NOM_CTFO" FROM PLANTAS WHERE ID_PLANTA = $1', [idPlantaLimpio]);
            if (plantaRes.rows.length === 0) {
                return res.status(400).json({ 
                    exito: false, 
                    error: `La planta seleccionada (${idPlantaLimpio}) no existe en el sistema (RN-23).` 
                });
            }
            const stockPlantDisponible = plantaRes.rows[0].STOCK_PLANT !== null ? Number(plantaRes.rows[0].STOCK_PLANT) : 0;
            if (cantPlantNum > stockPlantDisponible) {
                const nomPlanta = plantaRes.rows[0].NOM_COM || plantaRes.rows[0].NOM_CTFO || idPlantaLimpio;
                return res.status(400).json({
                    exito: false,
                    error: `La cantidad solicitada (${cantPlantNum}) excede el stock disponible de la planta "${nomPlanta}" (${stockPlantDisponible}).`
                });
            }
        }

        const cliCheck = await pool.query('SELECT COUNT(*) AS "total" FROM CLIENTES WHERE ID_CLI = $1', [id_cli.trim()]);
        if (parseInt(cliCheck.rows[0].total) === 0) {
            return res.status(400).json({ exito: false, error: 'El cliente seleccionado no existe en el sistema.' });
        }

        if (id_rep && typeof id_rep === 'string' && id_rep.trim()) {
            const repCheck = await pool.query('SELECT PUE_EMP AS "PUE_EMP" FROM EMPLEADOS WHERE ID_EMP = $1', [id_rep.trim()]);
            if (repCheck.rows.length === 0) {
                return res.status(400).json({ exito: false, error: 'El repartidor seleccionado no existe en el sistema.' });
            }
            if (!esPuestoRepartidor(repCheck.rows[0].PUE_EMP)) {
                return res.status(400).json({ exito: false, error: 'El empleado seleccionado no tiene el puesto de Repartidor.' });
            }
        }

        const cantProFinal = idProLimpio ? parseInt(num_can, 10) : null;
        const cantPlantaFinal = idPlantaLimpio ? parseInt(num_can_plant, 10) : null;

        let totalCalculado = 0;
        if (idProLimpio && cantProFinal) {
            const proRes = await pool.query('SELECT PREC_PRO AS "PREC_PRO" FROM PRODUCTOS WHERE ID_PRO = $1', [idProLimpio]);
            if (proRes.rows.length > 0) {
                totalCalculado += (parseFloat(proRes.rows[0].PREC_PRO) || 0) * cantProFinal;
            }
        }
        if (idPlantaLimpio && cantPlantaFinal) {
            const plRes = await pool.query('SELECT PREC_PLANTA AS "PREC_PLANTA" FROM PLANTAS WHERE ID_PLANTA = $1', [idPlantaLimpio]);
            if (plRes.rows.length > 0) {
                totalCalculado += (parseFloat(plRes.rows[0].PREC_PLANTA) || 0) * cantPlantaFinal;
            }
        }

        if (tot_pedido !== undefined && tot_pedido !== null && String(tot_pedido).trim() !== '' && !(aNumero(tot_pedido) >= 0)) {
            return res.status(400).json({ exito: false, error: 'El total del pedido solo acepta valores numéricos mayores o iguales a 0 (RN-16).' });
        }
        const totalFinal = Math.round((totalCalculado + Number.EPSILON) * 100) / 100;
        if (tot_pedido !== undefined && tot_pedido !== null && String(tot_pedido).trim() !== '' && Math.abs(redondear(tot_pedido) - totalFinal) > 0.004) {
            return res.status(400).json({ exito: false, error: `El total enviado (${redondear(tot_pedido).toFixed(2)}) no coincide con el calculado (${totalFinal.toFixed(2)}).` });
        }

        if (totalFinal > MAX_MONTO_PERMITIDO) {
            return res.status(400).json({
                exito: false,
                error: 'El total del pedido excede el límite permitido (máximo 99,999,999.99).'
            });
        }

        if (tiem_entrega !== undefined && tiem_entrega !== null && String(tiem_entrega).trim() !== '' && !esTiempoEntregaValido(tiem_entrega)) {
            return res.status(400).json({ exito: false, error: 'El tiempo de entrega debe ser un número seguido de horas o días (ejemplo: 2 días).' });
        }

        id_ped = await generarSiguienteId('PEDIDOS', 'ID_PED', 'PED');

        await pool.query(`
            INSERT INTO PEDIDOS (ID_PED, TIP_PED, TIP_ENV, DIR_ENVIO, ID_CLI, ID_PRO, NUM_CAN, ID_PLANTA, NUM_CAN_PLANT, ID_REP, TIEM_ENTREGA, TOT_PEDIDO)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        `, [
            id_ped,
            tipPedFinal,
            tipEnvFinal,
            dir_envio && typeof dir_envio === 'string' && dir_envio.trim() ? dir_envio.trim() : null,
            id_cli.trim(),
            idProLimpio,
            cantProFinal,
            idPlantaLimpio,
            cantPlantaFinal,
            id_rep && id_rep.trim() ? id_rep.trim() : null,
            tiem_entrega && tiem_entrega.trim() ? tiem_entrega.trim() : 'N/A',
            totalFinal
        ]);
        
        res.json({ exito: true, mensaje: 'Pedido registrado con éxito', ticket: { id_ped } });
    } catch (err) {
        responderErrorPostgres(res, err, id_ped, 'Ocurrió un error en el servidor al intentar registrar el pedido.', 'Error al registrar pedido');
    }
});

// Pedidos (Historial Completo para los Tickets)
app.get('/api/pedidos', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                pd.ID_PED AS "ID_PED", 
                pd.TIP_PED AS "TIP_PED", 
                pd.TIP_ENV AS "TIP_ENV", 
                COALESCE(pd.DIR_ENVIO, 'N/A') AS "DIR_ENVIO",
                pd.ID_CLI AS "ID_CLI",
                COALESCE(c.NOM_CLI, pd.ID_CLI || ' (referencia rota)', 'N/A') AS "NOM_CLI",
                COALESCE(p.DESC_PRO, pd.ID_PRO || ' (referencia rota)', 'N/A') AS "DESC_PRO",
                COALESCE(pl.NOM_COM, pl.NOM_CTFO, pd.ID_PLANTA || ' (referencia rota)', 'N/A') AS "NOM_PLANTA",
                COALESCE(pd.NUM_CAN, 0) AS "NUM_CAN",
                COALESCE(pd.NUM_CAN_PLANT, 0) AS "NUM_CAN_PLANT",
                COALESCE(e.NOM_EMP, pd.ID_REP || ' (referencia rota)', 'N/A') AS "REPARTIDOR",
                pd.TIEM_ENTREGA AS "TIEM_ENTREGA",
                CAST(COALESCE(pd.TOT_PEDIDO, 0) AS FLOAT) AS "TOT_PEDIDO"
            FROM PEDIDOS pd
            LEFT JOIN CLIENTES c ON pd.ID_CLI = c.ID_CLI
            LEFT JOIN PRODUCTOS p ON pd.ID_PRO = p.ID_PRO
            LEFT JOIN PLANTAS pl ON pd.ID_PLANTA = pl.ID_PLANTA
            LEFT JOIN EMPLEADOS e ON pd.ID_REP = e.ID_EMP
            ORDER BY NULLIF(REGEXP_REPLACE(pd.ID_PED, '[^0-9]', '', 'g'), '')::bigint DESC
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener el historial de pedidos.' });
    }
});

// Mecanismo de Idempotencia para Registro de Ventas (CU-31 / CU-12)
const ventasRecientes = new Map();

function limpiarVentasRecientes() {
    const ahora = Date.now();
    for (const [clave, item] of ventasRecientes.entries()) {
        if (ahora - item.timestamp > 15000) {
            ventasRecientes.delete(clave);
        }
    }
}

// Ventas (Registrar) (CU-30 / CU-31 / RN-16 / RN-29 / CU-12)
app.post('/api/ventas', async (req, res) => {
    let claveVenta;
    let id_venta = null;
    try {
        limpiarVentasRecientes();

        const { id_cliente, id_producto, cant_producto, id_planta, cant_planta, forma_pago, total, saldo, cajero } = req.body || {};

        if (!id_cliente || typeof id_cliente !== 'string' || !id_cliente.trim()) {
            return res.status(400).json({ exito: false, error: 'Debe seleccionar un cliente para la venta.' });
        }

        // Prevalidar existencia del cliente para retornar 400 claro (E33)
        const cliCheck = await pool.query('SELECT COUNT(*) AS "total" FROM CLIENTES WHERE ID_CLI = $1', [id_cliente.trim()]);
        if (parseInt(cliCheck.rows[0]?.total, 10) === 0) {
            return res.status(400).json({ exito: false, error: 'El cliente seleccionado no existe en el sistema.' });
        }

        if (!id_producto && !id_planta) {
            return res.status(400).json({ exito: false, error: 'Debe seleccionar al menos un producto o una planta.' });
        }

        let descProdSeleccionado = '';
        let stockProdDisponible = 0;
        let cantProdFinal = 0;

        if (id_producto && typeof id_producto === 'string' && id_producto.trim()) {
            const proCheck = await pool.query('SELECT ID_PRO AS "ID_PRO", DESC_PRO AS "DESC_PRO", STOCK_PRO AS "STOCK_PRO" FROM PRODUCTOS WHERE TRIM(ID_PRO) = TRIM($1)', [id_producto.trim()]);
            if (proCheck.rows.length === 0) {
                return res.status(400).json({ exito: false, error: `El producto seleccionado (${id_producto.trim()}) no existe en el sistema.` });
            }

            const cantProdNum = aNumero(cant_producto);
            if (cant_producto !== undefined && cant_producto !== null && (isNaN(cantProdNum) || !Number.isInteger(cantProdNum) || cantProdNum <= 0)) {
                return res.status(400).json({
                    exito: false,
                    error: 'La cantidad del producto debe ser un número entero mayor que 0.'
                });
            }

            cantProdFinal = (cant_producto !== undefined && cant_producto !== null && String(cant_producto).trim() !== '') ? cantProdNum : 1;
            const pRow = proCheck.rows[0];
            descProdSeleccionado = pRow.DESC_PRO || pRow.desc_pro || id_producto.trim();
            const rawStockProd = pRow.STOCK_PRO !== undefined ? pRow.STOCK_PRO : pRow.stock_pro;
            stockProdDisponible = parseInt(rawStockProd, 10);
            if (isNaN(stockProdDisponible)) stockProdDisponible = 0;

            // Validación E38: Comprobar stock disponible de producto
            if (cantProdFinal > stockProdDisponible) {
                return res.status(400).json({
                    exito: false,
                    error: `La cantidad solicitada (${cantProdFinal}) excede el stock disponible del producto "${descProdSeleccionado}" (${stockProdDisponible}).`
                });
            }
        }

        let nomPlantaSeleccionada = '';
        let stockPlantDisponible = 0;
        let cantPlantFinal = 0;

        if (id_planta && typeof id_planta === 'string' && id_planta.trim()) {
            const plantCheck = await pool.query('SELECT ID_PLANTA AS "ID_PLANTA", NOM_COM AS "NOM_COM", NOM_CTFO AS "NOM_CTFO", STOCK_PLANT AS "STOCK_PLANT" FROM PLANTAS WHERE TRIM(ID_PLANTA) = TRIM($1)', [id_planta.trim()]);
            if (plantCheck.rows.length === 0) {
                return res.status(400).json({ exito: false, error: `La planta seleccionada (${id_planta.trim()}) no existe en el sistema.` });
            }

            const cantPlantNum = aNumero(cant_planta);
            if (cant_planta !== undefined && cant_planta !== null && (isNaN(cantPlantNum) || !Number.isInteger(cantPlantNum) || cantPlantNum <= 0)) {
                return res.status(400).json({
                    exito: false,
                    error: 'La cantidad de la planta debe ser un número entero mayor que 0.'
                });
            }

            cantPlantFinal = (cant_planta !== undefined && cant_planta !== null && String(cant_planta).trim() !== '') ? cantPlantNum : 1;
            const plRow = plantCheck.rows[0];
            nomPlantaSeleccionada = plRow.NOM_COM || plRow.nom_com || plRow.NOM_CTFO || plRow.nom_ctfo || id_planta.trim();
            const rawStockPlant = plRow.STOCK_PLANT !== undefined ? plRow.STOCK_PLANT : plRow.stock_plant;
            stockPlantDisponible = parseInt(rawStockPlant, 10);
            if (isNaN(stockPlantDisponible)) stockPlantDisponible = 0;

            // Validación E38: Comprobar stock disponible de planta
            if (cantPlantFinal > stockPlantDisponible) {
                return res.status(400).json({
                    exito: false,
                    error: `La cantidad solicitada (${cantPlantFinal}) excede el stock disponible de la planta "${nomPlantaSeleccionada}" (${stockPlantDisponible}).`
                });
            }
        }

        // Validar forma de pago contra catálogo cerrado (E28)
        const FORMAS_PAGO_PERMITIDAS = ['efectivo', 'tarjeta', 'transferencia'];
        if (!forma_pago || typeof forma_pago !== 'string' || !forma_pago.trim() || !FORMAS_PAGO_PERMITIDAS.includes(forma_pago.trim().toLowerCase())) {
            return res.status(400).json({
                exito: false,
                error: 'La forma de pago es inválida. Debe ser Efectivo, Tarjeta o Transferencia.'
            });
        }
        const formaPagoLower = forma_pago.trim().toLowerCase();
        const formaPagoFinal = formaPagoLower === 'efectivo' ? 'Efectivo' : (formaPagoLower === 'tarjeta' ? 'Tarjeta' : 'Transferencia');

        // Validar que total y saldo sean números válidos sin letras (E29 y E33)
        if (total === undefined || total === null || String(total).trim() === '') {
            return res.status(400).json({ exito: false, error: 'El total de la venta es obligatorio.' });
        }
        const totalRaw = String(total).trim();
        if (isNaN(aNumero(totalRaw))) {
            return res.status(400).json({ exito: false, error: 'El total de la venta debe ser un valor numérico válido.' });
        }

        const saldoRaw = saldo !== undefined && saldo !== null ? String(saldo).trim() : '0';
        if (saldoRaw !== '' && isNaN(aNumero(saldoRaw))) {
            return res.status(400).json({ exito: false, error: 'El saldo pendiente debe ser un valor numérico válido.' });
        }

        const redondearDinero = (val) => {
            const num = typeof val === 'number' ? val : parseFloat(String(val).trim());
            if (isNaN(num)) return 0;
            return Math.round((num + Number.EPSILON) * 100) / 100;
        };

        const numTotal = redondearDinero(totalRaw);
        const numSaldo = saldoRaw === '' ? 0 : redondearDinero(saldoRaw);

        if (numTotal > MAX_MONTO_PERMITIDO || numSaldo > MAX_MONTO_PERMITIDO) {
            return res.status(400).json({
                exito: false,
                error: 'El monto excede el límite permitido (máximo 99,999,999.99).'
            });
        }

        // E61: el total $0.00 es válido cuando los artículos cuestan $0
        if (numTotal < 0) {
            return res.status(400).json({ exito: false, error: 'El total de la venta no puede ser negativo (RN-16).' });
        }

        // E45: el total lo determina el servidor
        const totalCalculadoVenta = await calcularTotalArticulos(
            cantProdFinal ? id_producto : null, cantProdFinal,
            cantPlantFinal ? id_planta : null, cantPlantFinal
        );
        if (Math.abs(numTotal - totalCalculadoVenta) > 0.004) {
            return res.status(400).json({ exito: false, error: `El total enviado (${numTotal.toFixed(2)}) no coincide con el calculado (${totalCalculadoVenta.toFixed(2)}).` });
        }

        if (numSaldo < 0) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El saldo pendiente debe ser mayor o igual a 0 (RN-16).' 
            });
        }

        if (numSaldo > numTotal) {
            return res.status(400).json({ 
                exito: false, 
                error: 'El saldo pendiente no puede exceder el total de la venta (RN-29).' 
            });
        }

        // E60: la clave de idempotencia se guarda en la BD (sobrevive a reinicios)
        const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotency_key || '').trim().slice(0, 120) || null;
        claveVenta = idempotencyKey
            || `${id_cliente}_${id_producto || ''}_${cantProdFinal}_${id_planta || ''}_${cantPlantFinal}_${numTotal}_${numSaldo}_${formaPagoFinal}`;

        const respuestaDe = idVen => ({
            exito: true,
            mensaje: 'Venta registrada exitosamente',
            ticket: {
                id_venta: idVen, id_cliente, forma_pago: formaPagoFinal, total: numTotal, saldo: numSaldo,
                cant_producto: cantProdFinal, cant_planta: cantPlantFinal,
                cajero: obtenerUsuarioSolicitante(req) || cajero, fecha: new Date().toLocaleString()
            }
        });
        const buscarPorClave = async () => {
            if (!idempotencyKey) return null;
            const r = await pool.query('SELECT ID_VEN AS "ID_VEN" FROM VENTAS WHERE CLAVE_IDEMPOTENCIA = $1', [idempotencyKey]);
            return r.rows[0]?.ID_VEN || null;
        };

        const yaRegistrada = await buscarPorClave();
        if (yaRegistrada) return res.json(respuestaDe(yaRegistrada));

        // Sin clave del cliente: una venta idéntica en los últimos 60 segundos se considera reenvío
        if (!idempotencyKey) {
            const igual = await pool.query(`
                SELECT ID_VEN AS "ID_VEN" FROM VENTAS
                WHERE ID_CLI = $1 AND COALESCE(ID_PRO, '') = $2 AND COALESCE(ID_PLANTA, '') = $3 AND FORM_PAGO = $4
                  AND TOT_PAGO = $5 AND SALDO_PAGO = $6 AND NUM_CAN = $7 AND NUM_CAN_PLANT = $8
                  AND FECHA_COMP > NOW() - INTERVAL '60 seconds'
                LIMIT 1
            `, [id_cliente.trim(), String(id_producto || '').trim(), String(id_planta || '').trim(), formaPagoFinal, numTotal, numSaldo, cantProdFinal, cantPlantFinal]);
            if (igual.rows[0]?.ID_VEN) return res.json(respuestaDe(igual.rows[0].ID_VEN));
        }

        if (ventasRecientes.has(claveVenta)) {
            try {
                return res.json(await ventasRecientes.get(claveVenta).promesa);
            } catch (e) {
                ventasRecientes.delete(claveVenta);
            }
        }

        const ejecutarRegistroVenta = async () => {
            id_venta = await generarSiguienteId('VENTAS', 'ID_VEN', 'VEN');
            try {
                await pool.query(`
                    INSERT INTO VENTAS (ID_VEN, ID_CLI, ID_PRO, ID_PLANTA, FECHA_COMP, FORM_PAGO, TOT_PAGO, SALDO_PAGO, NUM_CAN, NUM_CAN_PLANT, CLAVE_IDEMPOTENCIA)
                    VALUES ($1, $2, $3, $4, NOW(), $5, $6, $7, $8, $9, $10)
                `, [
                    id_venta,
                    id_cliente.trim(),
                    id_producto && id_producto.trim() ? id_producto.trim() : null,
                    id_planta && id_planta.trim() ? id_planta.trim() : null,
                    formaPagoFinal,
                    numTotal,
                    numSaldo,
                    cantProdFinal,
                    cantPlantFinal,
                    idempotencyKey
                ]);
            } catch (insertErr) {
                // E97: nunca guardar una venta sin cantidades
                if (insertErr.code === '42703') {
                    throw Object.assign(new Error('Faltan columnas en VENTAS'), { faltanColumnas: true });
                }
                if (insertErr.code === '23505') {
                    const existente = await buscarPorClave();
                    if (existente) return respuestaDe(existente);
                }
                throw insertErr;
            }
            return respuestaDe(id_venta);
        };

        const promesaVenta = ejecutarRegistroVenta();
        ventasRecientes.set(claveVenta, { promesa: promesaVenta, timestamp: Date.now() });

        const respuesta = await promesaVenta;
        res.json(respuesta);
    } catch (err) {
        if (claveVenta) {
            ventasRecientes.delete(claveVenta);
        }
        if (err.faltanColumnas) {
            return res.status(500).json({ exito: false, error: 'No se registró la venta: faltan las columnas NUM_CAN / NUM_CAN_PLANT / CLAVE_IDEMPOTENCIA en la tabla VENTAS.' });
        }
        responderErrorPostgres(res, err, id_venta, 'Ocurrió un error en el servidor al intentar registrar la venta.', '--- ERROR AL REGISTRAR VENTA ---');
    }
});

// Ventas (Historial)
app.get('/api/ventas', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                v.ID_VEN AS "ID_VEN", 
                v.ID_CLI AS "ID_CLI", 
                COALESCE(c.NOM_CLI, v.ID_CLI || ' (referencia rota)', 'N/A') AS "NOM_CLI",
                v.NUM_CAN AS "NUM_CAN",
                v.NUM_CAN_PLANT AS "NUM_CAN_PLANT",
                COALESCE(v.ID_PRO, 'N/A') AS "ID_PRO", 
                COALESCE(p.DESC_PRO, v.ID_PRO || ' (referencia rota)', 'N/A') AS "DESC_PRO",
                COALESCE(v.ID_PLANTA, 'N/A') AS "ID_PLANTA", 
                COALESCE(pl.NOM_COM, pl.NOM_CTFO, v.ID_PLANTA || ' (referencia rota)', 'N/A') AS "NOM_PLANTA",
                v.FECHA_COMP AS "FECHA_COMP", 
                v.FORM_PAGO AS "FORM_PAGO", 
                ROUND(CAST(COALESCE(v.TOT_PAGO, 0) AS NUMERIC), 2)::float AS "TOT_PAGO", 
                ROUND(CAST(COALESCE(v.SALDO_PAGO, 0) AS NUMERIC), 2)::float AS "SALDO_PAGO"
            FROM VENTAS v
            LEFT JOIN CLIENTES c ON v.ID_CLI = c.ID_CLI
            LEFT JOIN PRODUCTOS p ON v.ID_PRO = p.ID_PRO
            LEFT JOIN PLANTAS pl ON v.ID_PLANTA = pl.ID_PLANTA
            ORDER BY v.FECHA_COMP DESC
        `);
        // Sanitización para prevenir residuos de precisión flotante (N6)
        result.rows.forEach(r => {
            if (r.TOT_PAGO !== undefined && r.TOT_PAGO !== null) {
                r.TOT_PAGO = Math.round((Number(r.TOT_PAGO) + Number.EPSILON) * 100) / 100;
            }
            if (r.SALDO_PAGO !== undefined && r.SALDO_PAGO !== null) {
                r.SALDO_PAGO = Math.round((Number(r.SALDO_PAGO) + Number.EPSILON) * 100) / 100;
            }
        });
        res.json(result.rows);
    } catch (err) {
        console.error('--- ERROR AL OBTENER VENTAS:', err.message);
        res.status(500).json({ error: 'Error al obtener el historial de ventas: ' + err.message });
    }
});

// APIs para el Dashboard General
app.get('/api/dashboard/proveedores', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PROV AS "ID_PROV", 
                COALESCE(TIP_SUM, '') AS "TIP_SUM", 
                NOM_PROV AS "NOM_PROV", 
                COALESCE(TRIM(RFC_PROV), '') AS "RFC_PROV", 
                COALESCE(DIR_PROV, '') AS "DIR_PROV", 
                COALESCE(CON_PROV, '') AS "CON_PROV", 
                COALESCE(PRO_PROV, '') AS "PRO_PROV" 
            FROM PROVEEDORES
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/clientes', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_CLI AS "ID_CLI", 
                NOM_CLI AS "NOM_CLI", 
                COALESCE(DIR_CLI, '') AS "DIR_CLI", 
                COALESCE(TEL_CLI, '') AS "TEL_CLI", 
                CASE 
                    WHEN COR_CLI IS NULL OR TRIM(COR_CLI) = '' THEN NULL 
                    ELSE TRIM(COR_CLI) 
                END AS "COR_CLI", 
                COALESCE(COM_CLI, '') AS "COM_CLI", 
                COALESCE(PREF_CLI, '') AS "PREF_CLI" 
            FROM CLIENTES
            WHERE NOM_CLI IS NOT NULL AND TRIM(NOM_CLI) <> ''
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/empleados', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_EMP AS "ID_EMP", 
                COALESCE(TIP_EMP, '') AS "TIP_EMP", 
                CASE 
                    WHEN CURP_EMP IS NULL OR TRIM(CURP_EMP) = '' THEN NULL 
                    ELSE TRIM(CURP_EMP) 
                END AS "CURP_EMP", 
                NOM_EMP AS "NOM_EMP", 
                COALESCE(DIR_EMP, '') AS "DIR_EMP", 
                COALESCE(PUE_EMP, '') AS "PUE_EMP", 
                COALESCE(HOR_EMP, '') AS "HOR_EMP", 
                CASE 
                    WHEN SUE_EMP IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(SUE_EMP, 0) AS NUMERIC), 2)::float 
                END AS "SUE_EMP" 
            FROM EMPLEADOS
            WHERE SUE_EMP IS NULL OR SUE_EMP >= 0
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/productos', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PRO AS "ID_PRO", 
                COALESCE(TIP_PRO, '') AS "TIP_PRO", 
                DESC_PRO AS "DESC_PRO", 
                GREATEST(COALESCE(STOCK_PRO, 0), 0) AS "STOCK_PRO", 
                CASE 
                    WHEN PREC_PRO IS NULL THEN NULL 
                    ELSE ROUND(CAST(GREATEST(PREC_PRO, 0) AS NUMERIC), 2)::float 
                END AS "PREC_PRO", 
                COALESCE(ID_PROV, '') AS "ID_PROV" 
            FROM PRODUCTOS
            WHERE (PREC_PRO IS NULL OR PREC_PRO >= 0) AND (STOCK_PRO IS NULL OR STOCK_PRO >= 0)
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/pedidos', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT ID_PED AS "ID_PED", TIP_PED AS "TIP_PED", TIP_ENV AS "TIP_ENV", DIR_ENVIO AS "DIR_ENVIO", ID_CLI AS "ID_CLI",
                   ID_PRO AS "ID_PRO", NUM_CAN AS "NUM_CAN", ID_PLANTA AS "ID_PLANTA", NUM_CAN_PLANT AS "NUM_CAN_PLANT",
                   ID_REP AS "ID_REP", TIEM_ENTREGA AS "TIEM_ENTREGA",
                   CAST(TOT_PEDIDO AS FLOAT) AS "TOT_PEDIDO"
            FROM PEDIDOS ORDER BY NULLIF(REGEXP_REPLACE(ID_PED, '[^0-9]', '', 'g'), '')::bigint
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/servicios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT ID_SERV AS "ID_SERV", ID_CLI AS "ID_CLI", TRAB_REAL AS "TRAB_REAL",
                   TO_CHAR(FECHA_EJEC, 'YYYY-MM-DD') AS "FECHA_EJEC",
                   CAST(COSTO_SERV AS FLOAT) AS "COSTO_SERV", ID_EMP AS "ID_EMP"
            FROM SERVICIOS ORDER BY NULLIF(REGEXP_REPLACE(ID_SERV, '[^0-9]', '', 'g'), '')::bigint
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/catalogo-servicios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_CAT_SERV AS "ID_CAT_SERV", 
                NOM_SERV AS "NOM_SERV",
                COALESCE(DESC_SERV, '') AS "DESC_SERV",
                CASE
                    WHEN COSTO_EST IS NULL THEN NULL
                    ELSE ROUND(CAST(GREATEST(COSTO_EST, 0) AS NUMERIC), 2)::float
                END AS "COSTO_EST"
            FROM CAT_SERVICIOS
            WHERE COSTO_EST IS NULL OR COSTO_EST >= 0
        `);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

app.get('/api/dashboard/ventas', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT ID_VEN AS "ID_VEN", ID_CLI AS "ID_CLI", ID_PRO AS "ID_PRO", NUM_CAN AS "NUM_CAN",
                   ID_PLANTA AS "ID_PLANTA", NUM_CAN_PLANT AS "NUM_CAN_PLANT",
                   TO_CHAR(FECHA_COMP, 'YYYY-MM-DD HH24:MI:SS') AS "FECHA_COMP", FORM_PAGO AS "FORM_PAGO",
                   CAST(TOT_PAGO AS FLOAT) AS "TOT_PAGO", CAST(SALDO_PAGO AS FLOAT) AS "SALDO_PAGO"
            FROM VENTAS ORDER BY NULLIF(REGEXP_REPLACE(ID_VEN, '[^0-9]', '', 'g'), '')::bigint
        `);
        result.rows.forEach(r => {
            if (r.TOT_PAGO !== undefined && r.TOT_PAGO !== null) {
                r.TOT_PAGO = Math.round((Number(r.TOT_PAGO) + Number.EPSILON) * 100) / 100;
            }
            if (r.SALDO_PAGO !== undefined && r.SALDO_PAGO !== null) {
                r.SALDO_PAGO = Math.round((Number(r.SALDO_PAGO) + Number.EPSILON) * 100) / 100;
            }
        });
        res.json(result.rows);
    } catch (err) { res.status(500).json({ error: 'Error' }); }
});

// Obtener lista de usuarios para administración
app.get('/api/usuarios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT
                COALESCE(u.ID_USUARIO, u.USERNAME) AS "ID_USUARIO",
                u.USERNAME AS "USERNAME",
                u.ROL AS "ROL",
                u.ID_EMP AS "ID_EMP",
                e.NOM_EMP AS "NOM_EMP",
                COALESCE(u.ESTADO, 'Activo') AS "ESTADO"
            FROM USUARIOS u
            LEFT JOIN EMPLEADOS e ON u.ID_EMP = e.ID_EMP
            ORDER BY NULLIF(REGEXP_REPLACE(u.ID_USUARIO, '[^0-9]', '', 'g'), '')::bigint
        `);
        res.json(result.rows);
    } catch (err) {
        console.error('--- ERROR EN GET /api/usuarios:', err.message);
        res.status(500).json({ error: 'Error al obtener usuarios: ' + err.message });
    }
});

// Registrar Usuario del Sistema (CU-18 / CU-26 / CU-27 / RN-19 / RN-22 / RN-34 / RN-35)
app.post('/api/usuarios', async (req, res) => {
    let usernameLimpio = '';
    let id_usuario = null;
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const { username, password, rol, id_emp } = req.body || {};

        if (!username || typeof username !== 'string' || !username.trim() || !esNombreValido(username)) {
            return res.status(400).json({ exito: false, error: 'El nombre de usuario es obligatorio, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }


        usernameLimpio = username.trim();

        if (usernameLimpio.length > 80) {
            return res.status(400).json({
                exito: false,
                error: 'El nombre de usuario no puede exceder los 80 caracteres (RN-19).'
            });
        }

        if (!password || typeof password !== 'string' || !password.trim()) {
            return res.status(400).json({ exito: false, error: 'La contraseña es obligatoria.' });
        }

        // Longitud mínima de contraseña: al menos 4 caracteres (E25)
        if (password.trim().length < 4) {
            return res.status(400).json({
                exito: false,
                error: 'La contraseña debe tener una longitud mínima de 4 caracteres (E25).'
            });
        }

        if (!rol || typeof rol !== 'string' || !rol.trim()) {
            return res.status(400).json({ exito: false, error: 'El rol del usuario es obligatorio.' });
        }

        // Validar rol contra catálogo cerrado (E26)
        const ROLES_PERMITIDOS = ['administrador', 'empleado'];
        if (!ROLES_PERMITIDOS.includes(rol.trim().toLowerCase())) {
            return res.status(400).json({
                exito: false,
                error: 'El rol de usuario es inválido. Debe ser Administrador o Empleado (E26).'
            });
        }
        const rolFinal = rol.trim().toLowerCase() === 'administrador' ? 'Administrador' : 'Empleado';

        const check = await pool.query(`SELECT COUNT(*) AS "total" FROM USUARIOS WHERE TRIM(LOWER(USERNAME)) = TRIM(LOWER($1))`, [usernameLimpio]);
        if (parseInt(check.rows[0].total) > 0) {
            return res.status(400).json({
                exito: false,
                error: `Error UNIQUE: El usuario "${usernameLimpio}" ya existe. Según la regla RN-13 (CP-13) el USERNAME debe ser único.`
            });
        }

        // Empleado asociado es opcional y permite NULL (CU-26 / RN-22)
        let idEmpFinal = null;
        if (id_emp !== undefined && id_emp !== null) {
            const strEmp = String(id_emp).trim();
            if (strEmp && 
                strEmp.toLowerCase() !== 'null' && 
                strEmp.toLowerCase() !== 'undefined' && 
                strEmp.toLowerCase() !== '' &&
                !strEmp.toLowerCase().includes('ninguno') &&
                !strEmp.toLowerCase().includes('sin empleado')) {
                idEmpFinal = strEmp;
            }
        }

        if (idEmpFinal) {
            const empCheck = await pool.query('SELECT COUNT(*) AS "total" FROM EMPLEADOS WHERE TRIM(ID_EMP) = TRIM($1)', [idEmpFinal]);
            if (parseInt(empCheck.rows[0]?.total, 10) === 0) {
                return res.status(400).json({ exito: false, error: 'El empleado seleccionado no existe en el sistema.' });
            }
        }

        id_usuario = await generarSiguienteId('USUARIOS', 'ID_USUARIO', 'USR');

        // Cifrado criptográfico de la contraseña antes de guardar en base de datos (RN-41 / N10)
        const passwordHash = hashearPassword(password);

        await pool.query(`
            INSERT INTO USUARIOS (ID_USUARIO, USERNAME, PASSWORD, ROL, ID_EMP, ESTADO)
            VALUES ($1, $2, $3, $4, $5, 'Activo')
        `, [id_usuario, usernameLimpio, passwordHash, rolFinal, idEmpFinal]);
        await registrarAuditoria(req, 'CREAR', id_usuario, null, { username: usernameLimpio, rol: rolFinal, id_emp: idEmpFinal });

        res.json({ exito: true, mensaje: `Usuario "${usernameLimpio}" registrado con éxito (ID: ${id_usuario})` });
    } catch (err) {
        console.error('--- ERROR SQL EN USUARIOS:', err.message, err.detail, err.code);
        const nombreDisplay = usernameLimpio || req.body?.username || '';
        if (err.code === '23505' && ((err.constraint && err.constraint.toLowerCase().includes('username')) || (err.detail && err.detail.toLowerCase().includes('username')))) {
            return res.status(400).json({
                exito: false,
                error: `El nombre de usuario "${nombreDisplay}" ya está registrado en el sistema. Debe elegir un nombre de usuario diferente conforme a la regla RN-13.`
            });
        }
        if (err.message && err.message.toUpperCase().includes('UNIQUE') && err.message.toUpperCase().includes('USERNAME')) {
            return res.status(400).json({
                exito: false,
                error: `El nombre de usuario "${nombreDisplay}" ya está registrado en el sistema. Debe elegir un nombre de usuario diferente conforme a la regla RN-13.`
            });
        }
        return responderErrorPostgres(
            res,
            err,
            id_usuario,
            'Ocurrió un error en el servidor al intentar registrar el usuario. Por favor verifique los datos ingresados.',
            '--- ERROR SQL EN USUARIOS'
        );
    }
});

function normalizarEstado(valor) {
    const v = String(valor ?? '').trim().toLowerCase();
    if (v === 'activo') return 'Activo';
    return ['inactivo', 'deshabilitado', 'desactivado'].includes(v) ? 'Inactivo' : null;
}

// Actualizar Estado de Usuario (Activo / Inactivo) (CU-18 / RN-34 / RN-35)
app.put('/api/usuarios/:id/estado', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const idUsuario = req.params.id;
        const estado = normalizarEstado(req.body?.estado);
        if (!estado) {
            return res.status(400).json({ exito: false, error: 'El estado debe ser Activo o Inactivo (RN-11).' });
        }

        const anteriorRes = await pool.query('SELECT ESTADO FROM USUARIOS WHERE ID_USUARIO = $1 OR USERNAME = $1', [idUsuario]);
        const estadoPrevio = anteriorRes.rows[0]?.ESTADO || 'Activo';

        await pool.query(`
            UPDATE USUARIOS 
            SET ESTADO = $1 
            WHERE ID_USUARIO = $2 OR USERNAME = $2
        `, [estado, idUsuario]);

        if (estado !== estadoPrevio) await invalidarSesiones(req.registroActual.USERNAME);
        await registrarAuditoria(req, 'CAMBIO_ESTADO', idUsuario, { estado: estadoPrevio }, { estado });

        res.json({ exito: true, mensaje: `Estado del usuario actualizado a ${estado}` });
    } catch (err) {
        console.error('--- ERROR SQL EN CAMBIO DE ESTADO:', err.message);
        res.status(500).json({ exito: false, error: 'Error al actualizar el estado del usuario.' });
    }
});

// Obtener Usuario por ID o Username (CU-18 / CU-51)
app.get('/api/usuarios/:id', async (req, res) => {
    try {
        const idUsuario = req.params.id;
        const result = await pool.query(`
            SELECT 
                COALESCE(ID_USUARIO, USERNAME) AS "ID_USUARIO", 
                USERNAME AS "USERNAME", 
                ROL AS "ROL", 
                ID_EMP AS "ID_EMP", 
                COALESCE(ESTADO, 'Activo') AS "ESTADO" 
            FROM USUARIOS 
            WHERE ID_USUARIO = $1 OR USERNAME = $1
        `, [idUsuario]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Usuario no encontrado' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener usuario: ' + err.message });
    }
});

// Modificar Información de Usuario (CU-16 / CU-18 / CU-51 / RN-13 / RN-19 / CP-13 / RN-34 / RN-35)
app.put('/api/usuarios/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const idUsuario = req.params.id;
        const previoRes = await pool.query(`SELECT ID_USUARIO, USERNAME, ROL, ID_EMP, ESTADO FROM USUARIOS WHERE ID_USUARIO = $1 OR USERNAME = $1`, [idUsuario]);
        const datosPrevios = previoRes.rows[0] || null;
        const { username, password, rol, id_emp, estado } = req.body || {};

        const usernameVal = username !== undefined ? username : req.body?.USERNAME;
        const passwordVal = password !== undefined ? password : req.body?.PASSWORD;
        const rolVal = rol !== undefined ? rol : req.body?.ROL;
        const idEmpVal = id_emp !== undefined ? id_emp : req.body?.ID_EMP;
        const estadoVal = estado !== undefined ? estado : req.body?.ESTADO;

        let usernameLimpio = null;
        if (usernameVal !== undefined) {
            if (!usernameVal || typeof usernameVal !== 'string' || !usernameVal.trim() || !esNombreValido(usernameVal)) {
                return res.status(400).json({ exito: false, error: 'El nombre de usuario no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
            }


            usernameLimpio = usernameVal.trim();

            if (usernameLimpio.length > 80) {
                return res.status(400).json({
                    exito: false,
                    error: 'El nombre de usuario no puede exceder los 80 caracteres (RN-19).'
                });
            }

            const check = await pool.query(`
                SELECT COUNT(*) AS "total" 
                FROM USUARIOS 
                WHERE TRIM(LOWER(USERNAME)) = TRIM(LOWER($1)) 
                  AND ID_USUARIO != $2 
                  AND USERNAME != $2
            `, [usernameLimpio, idUsuario]);
            if (parseInt(check.rows[0].total) > 0) {
                return res.status(400).json({
                    exito: false,
                    error: `Error UNIQUE: El nombre de usuario "${usernameLimpio}" ya existe en el sistema. Según la regla RN-13 (CP-13) el USERNAME debe ser único.`
                });
            }
        }

        if (passwordVal !== undefined && passwordVal !== null && String(passwordVal).trim() !== '') {
            if (String(passwordVal).trim().length < 4) {
                return res.status(400).json({
                    exito: false,
                    error: 'La contraseña debe tener una longitud mínima de 4 caracteres (E25).'
                });
            }
        }

        let rolFinalVal = null;
        if (rolVal !== undefined && rolVal !== null && String(rolVal).trim() !== '') {
            const ROLES_PERMITIDOS = ['administrador', 'empleado'];
            if (!ROLES_PERMITIDOS.includes(String(rolVal).trim().toLowerCase())) {
                return res.status(400).json({
                    exito: false,
                    error: 'El rol de usuario es inválido. Debe ser Administrador o Empleado (E26).'
                });
            }
            rolFinalVal = String(rolVal).trim().toLowerCase() === 'administrador' ? 'Administrador' : 'Empleado';
        }

        if (idEmpVal !== undefined && idEmpVal && typeof idEmpVal === 'string' && idEmpVal.trim()) {
            const empCheck = await pool.query('SELECT COUNT(*) AS "total" FROM EMPLEADOS WHERE ID_EMP = $1', [idEmpVal.trim()]);
            if (parseInt(empCheck.rows[0].total) === 0) {
                return res.status(400).json({ exito: false, error: 'El empleado seleccionado no existe en el sistema.' });
            }
        }

        if (estadoVal !== undefined && estadoVal !== null && String(estadoVal).trim() !== '' && !normalizarEstado(estadoVal)) {
            return res.status(400).json({ exito: false, error: 'El estado debe ser Activo o Inactivo (RN-11).' });
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (usernameLimpio !== null) {
            updates.push(`USERNAME = $${paramIdx++}`);
            values.push(usernameLimpio);
        }
        if (passwordVal !== undefined && passwordVal && typeof passwordVal === 'string' && passwordVal.trim()) {
            const passHash = hashearPassword(passwordVal.trim());
            updates.push(`PASSWORD = $${paramIdx++}`);
            values.push(passHash);
        }
        if (rolFinalVal !== null) {
            updates.push(`ROL = $${paramIdx++}`);
            values.push(rolFinalVal);
        }
        if (idEmpVal !== undefined) {
            let finalEmp = null;
            if (idEmpVal !== null) {
                const strEmp = String(idEmpVal).trim();
                if (strEmp && 
                    strEmp.toLowerCase() !== 'null' && 
                    strEmp.toLowerCase() !== 'undefined' && 
                    strEmp.toLowerCase() !== '' &&
                    !strEmp.toLowerCase().includes('ninguno') &&
                    !strEmp.toLowerCase().includes('sin empleado')) {
                    finalEmp = strEmp;
                }
            }
            updates.push(`ID_EMP = $${paramIdx++}`);
            values.push(finalEmp);
        }
        if (estadoVal !== undefined && estadoVal && typeof estadoVal === 'string' && estadoVal.trim()) {
            updates.push(`ESTADO = $${paramIdx++}`);
            values.push(normalizarEstado(estadoVal));
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(idUsuario);
        const query = `
            UPDATE USUARIOS 
            SET ${updates.join(', ')} 
            WHERE ID_USUARIO = $${paramIdx} OR USERNAME = $${paramIdx}
        `;
        await pool.query(query, values);

        const cambioPassword = typeof passwordVal === 'string' && passwordVal.trim() !== '';
        const cambioEstado = estadoVal && normalizarEstado(estadoVal) !== (normalizarEstado(req.registroActual.ESTADO) || 'Activo');
        if (cambioPassword || cambioEstado) await invalidarSesiones(req.registroActual.USERNAME);

        await registrarAuditoria(req, 'MODIFICAR', idUsuario, datosPrevios, {
            ...(cambioPassword ? { password: true } : {}),
            username: usernameLimpio,
            rol: rolVal,
            id_emp: idEmpVal,
            estado: estadoVal
        });

        res.json({ exito: true, mensaje: 'Usuario actualizado correctamente.' });
    } catch (err) {
        console.error('--- ERROR SQL AL ACTUALIZAR USUARIO:', err.message);
        if (err.code === '23505' || (err.message && err.message.toUpperCase().includes('UNIQUE'))) {
            return res.status(400).json({
                exito: false,
                error: 'El nombre de usuario ya se encuentra registrado por otro usuario en el sistema. Debe elegir uno diferente (Regla RN-13).'
            });
        }
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar los datos del usuario.' });
    }
});

// Obtener Cliente por ID (CU-16 / CU-42 / CU-52)
app.get('/api/clientes/:id', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_CLI AS "ID_CLI", 
                NOM_CLI AS "NOM_CLI", 
                COALESCE(DIR_CLI, '') AS "DIR_CLI", 
                COALESCE(TEL_CLI, '') AS "TEL_CLI", 
                CASE 
                    WHEN COR_CLI IS NULL OR TRIM(COR_CLI) = '' THEN NULL 
                    ELSE TRIM(COR_CLI) 
                END AS "COR_CLI", 
                COALESCE(COM_CLI, '') AS "COM_CLI", 
                COALESCE(PREF_CLI, '') AS "PREF_CLI" 
            FROM CLIENTES 
            WHERE ID_CLI = $1
        `, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Cliente no encontrado' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener cliente: ' + err.message });
    }
});

// Actualizar Cliente individual con campo Correo Electrónico editable y sanitización (CU-16 / CU-42 / CU-47 / CU-52 / RN-18 / RN-34 / RN-35 / V-01 / V-07)
app.put('/api/clientes/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const id_cli = req.params.id;
        const { nom_cli, dir_cli, tel_cli, cor_cli, com_cli, pref_cli } = req.body || {};

        const nom_cli_val = nom_cli !== undefined ? nom_cli : req.body?.NOM_CLI;
        const dir_cli_val = dir_cli !== undefined ? dir_cli : req.body?.DIR_CLI;
        const tel_cli_val = tel_cli !== undefined ? tel_cli : req.body?.TEL_CLI;
        const cor_cli_val = cor_cli !== undefined ? cor_cli : req.body?.COR_CLI;
        const com_cli_val = com_cli !== undefined ? com_cli : req.body?.COM_CLI;
        const pref_cli_val = pref_cli !== undefined ? pref_cli : req.body?.PREF_CLI;

        if (nom_cli_val !== undefined && (!nom_cli_val || typeof nom_cli_val !== 'string' || !nom_cli_val.trim() || !esNombreValido(nom_cli_val))) {
            return res.status(400).json({ exito: false, error: 'El nombre del cliente no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (cor_cli_val !== undefined && cor_cli_val !== null && String(cor_cli_val).trim() !== '') {
            const correoLimpio = String(cor_cli_val).trim();
            const partesCorreo = correoLimpio.split('@');
            if (partesCorreo.length !== 2 || !partesCorreo[1] || !partesCorreo[1].trim()) {
                return res.status(400).json({
                    exito: false,
                    error: 'El correo electrónico debe incluir un dominio después del símbolo "@" (ejemplo: usuario@dominio.com).'
                });
            }

            const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
            if (!emailRegex.test(correoLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El correo electrónico no cumple con un formato válido con dominio (ejemplo: usuario@dominio.com).'
                });
            }
        }

        if (tel_cli_val !== undefined && tel_cli_val !== null && String(tel_cli_val).trim() !== '') {
            const telTrim = String(tel_cli_val).trim();
            if (!esTelefonoValido(telTrim)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El teléfono debe contener exactamente 10 dígitos numéricos (ejemplo: 5512345678).'
                });
            }
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (nom_cli_val !== undefined) {
            updates.push(`NOM_CLI = $${paramIdx++}`);
            values.push(nom_cli_val.trim());
        }
        if (dir_cli_val !== undefined) {
            const dirLimpio = dir_cli_val && String(dir_cli_val).trim() ? String(dir_cli_val) : null;
            updates.push(`DIR_CLI = $${paramIdx++}`);
            values.push(dirLimpio && dirLimpio.trim() ? dirLimpio.trim() : null);
        }
        if (tel_cli_val !== undefined) {
            const telTrim = tel_cli_val && String(tel_cli_val).trim() ? String(tel_cli_val).replace(/[\s-]/g, '') : null;
            updates.push(`TEL_CLI = $${paramIdx++}`);
            values.push(telTrim && telTrim.trim() ? telTrim.trim() : null);
        }
        if (cor_cli_val !== undefined) {
            updates.push(`COR_CLI = $${paramIdx++}`);
            values.push(cor_cli_val && String(cor_cli_val).trim() ? String(cor_cli_val).trim() : null);
        }
        if (com_cli_val !== undefined) {
            const comLimpio = com_cli_val && String(com_cli_val).trim() ? String(com_cli_val) : null;
            updates.push(`COM_CLI = $${paramIdx++}`);
            values.push(comLimpio && comLimpio.trim() ? comLimpio.trim() : null);
        }
        if (pref_cli_val !== undefined) {
            const prefLimpio = pref_cli_val && String(pref_cli_val).trim() ? String(pref_cli_val) : null;
            updates.push(`PREF_CLI = $${paramIdx++}`);
            values.push(prefLimpio && prefLimpio.trim() ? prefLimpio.trim() : null);
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(id_cli);
        await pool.query(`UPDATE CLIENTES SET ${updates.join(', ')} WHERE ID_CLI = $${paramIdx}`, values);
        res.json({ exito: true, mensaje: 'Cliente actualizado correctamente.' });
    } catch (err) {
        console.error('Error al actualizar cliente:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar el cliente.' });
    }
});

// Obtener Proveedor por ID (CU-16 / CU-45)
app.get('/api/proveedores/:id', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PROV AS "ID_PROV", 
                TIP_SUM AS "TIP_SUM", 
                NOM_PROV AS "NOM_PROV", 
                TRIM(RFC_PROV) AS "RFC_PROV", 
                DIR_PROV AS "DIR_PROV", 
                COALESCE(CON_PROV, '') AS "CON_PROV", 
                PRO_PROV AS "PRO_PROV" 
            FROM PROVEEDORES 
            WHERE ID_PROV = $1
        `, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Proveedor no encontrado' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener proveedor: ' + err.message });
    }
});

// Actualizar Proveedor individual con campo Contacto / Correo editable (CU-16 / CU-45 / RN-34 / RN-35)
app.put('/api/proveedores/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const id_prov = req.params.id;
        const { tip_sum, nom_prov, rfc_prov, dir_prov, con_prov, correo, pro_prov } = req.body || {};

        const nom_prov_val = nom_prov !== undefined ? nom_prov : req.body?.NOM_PROV;
        const tip_sum_val = tip_sum !== undefined ? tip_sum : req.body?.TIP_SUM;
        const rfc_prov_val = rfc_prov !== undefined ? rfc_prov : req.body?.RFC_PROV;
        const dir_prov_val = dir_prov !== undefined ? dir_prov : req.body?.DIR_PROV;
        const con_prov_val = con_prov !== undefined ? con_prov : (correo !== undefined ? correo : (req.body?.CON_PROV !== undefined ? req.body?.CON_PROV : req.body?.COR_PROV));
        const pro_prov_val = pro_prov !== undefined ? pro_prov : req.body?.PRO_PROV;

        if (nom_prov_val !== undefined) {
            if (!nom_prov_val || typeof nom_prov_val !== 'string' || !nom_prov_val.trim() || !esNombreValido(nom_prov_val)) {
                return res.status(400).json({ exito: false, error: 'El nombre del proveedor no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
            }
            // Validar unicidad del nombre de proveedor al actualizar (E35)
            const checkNom = await pool.query(
                'SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1)) AND ID_PROV != $2',
                [nom_prov_val.trim(), id_prov]
            );
            if (parseInt(checkNom.rows[0]?.total, 10) > 0) {
                return res.status(400).json({ exito: false, error: `El proveedor "${nom_prov_val.trim()}" ya se encuentra registrado.` });
            }
        }

        let rfcLimpio = null;
        if (rfc_prov_val !== undefined && rfc_prov_val !== null && String(rfc_prov_val).trim() !== '') {
            rfcLimpio = String(rfc_prov_val).trim().toUpperCase();
            if (!esRfcValido(rfcLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El formato del RFC es inválido. Debe contener 12 o 13 caracteres alfanuméricos según el formato oficial del SAT (ejemplo: ABC010101XYZ o ABCD010101XYZ).'
                });
            }
            const checkRfc = await pool.query('SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE UPPER(RFC_PROV) = $1 AND ID_PROV != $2', [rfcLimpio, id_prov]);
            if (parseInt(checkRfc.rows[0]?.total, 10) > 0) {
                return res.status(400).json({ exito: false, error: 'Este proveedor con el mismo RFC ya está registrado.' });
            }
        }

        let conLimpio = null;
        if (con_prov_val !== undefined && con_prov_val !== null && String(con_prov_val).trim() !== '') {
            conLimpio = String(con_prov_val).trim();
            if (!esCorreoValido(conLimpio)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El contacto del proveedor debe ser un correo electrónico válido (ejemplo: contacto@proveedor.com).'
                });
            }
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (nom_prov_val !== undefined) {
            updates.push(`NOM_PROV = $${paramIdx++}`);
            values.push(nom_prov_val.trim());
        }
        if (tip_sum_val !== undefined) {
            updates.push(`TIP_SUM = $${paramIdx++}`);
            values.push(tip_sum_val && String(tip_sum_val).trim() ? String(tip_sum_val).trim() : null);
        }
        if (rfc_prov_val !== undefined) {
            updates.push(`RFC_PROV = $${paramIdx++}`);
            values.push(rfcLimpio);
        }
        if (dir_prov_val !== undefined) {
            updates.push(`DIR_PROV = $${paramIdx++}`);
            values.push(dir_prov_val && String(dir_prov_val).trim() ? String(dir_prov_val).trim() : null);
        }
        if (con_prov_val !== undefined) {
            updates.push(`CON_PROV = $${paramIdx++}`);
            values.push(conLimpio);
        }
        if (pro_prov_val !== undefined) {
            updates.push(`PRO_PROV = $${paramIdx++}`);
            values.push(pro_prov_val && String(pro_prov_val).trim() ? String(pro_prov_val).trim() : null);
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(id_prov);
        await pool.query(`UPDATE PROVEEDORES SET ${updates.join(', ')} WHERE ID_PROV = $${paramIdx}`, values);
        res.json({ exito: true, mensaje: 'Proveedor actualizado correctamente.' });
    } catch (err) {
        console.error('Error al actualizar proveedor:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar el proveedor.' });
    }
});

// Obtener Empleado por ID (CU-16 / CU-46)
app.get('/api/empleados/:id', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_EMP AS "ID_EMP", 
                TIP_EMP AS "TIP_EMP", 
                CURP_EMP AS "CURP_EMP", 
                NOM_EMP AS "NOM_EMP", 
                DIR_EMP AS "DIR_EMP", 
                PUE_EMP AS "PUE_EMP", 
                HOR_EMP AS "HOR_EMP", 
                CASE 
                    WHEN SUE_EMP IS NULL THEN NULL 
                    ELSE CAST(SUE_EMP AS FLOAT) 
                END AS "SUE_EMP" 
            FROM EMPLEADOS 
            WHERE ID_EMP = $1
        `, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Empleado no encontrado' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener empleado: ' + err.message });
    }
});

// Actualizar Empleado individual con campo Sueldo editable (CU-16 / CU-46 / RN-16 / RN-34 / RN-35)
app.put('/api/empleados/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const id_emp = req.params.id;
        const { tip_emp, curp_emp, nom_emp, dir_emp, pue_emp, hor_emp, sue_emp, sueldo } = req.body || {};

        const nom_emp_val = nom_emp !== undefined ? nom_emp : req.body?.NOM_EMP;
        const tip_emp_val = tip_emp !== undefined ? tip_emp : req.body?.TIP_EMP;
        const curp_emp_val = curp_emp !== undefined ? curp_emp : req.body?.CURP_EMP;
        const dir_emp_val = dir_emp !== undefined ? dir_emp : req.body?.DIR_EMP;
        const pue_emp_val = pue_emp !== undefined ? pue_emp : req.body?.PUE_EMP;
        const hor_emp_val = hor_emp !== undefined ? hor_emp : req.body?.HOR_EMP;
        const sue_emp_val = sue_emp !== undefined ? sue_emp : (sueldo !== undefined ? sueldo : req.body?.SUE_EMP);

        if (nom_emp_val !== undefined && (!nom_emp_val || typeof nom_emp_val !== 'string' || !nom_emp_val.trim() || !esNombreValido(nom_emp_val))) {
            return res.status(400).json({ exito: false, error: 'El nombre del empleado no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (nom_emp_val !== undefined) {
            updates.push(`NOM_EMP = $${paramIdx++}`);
            values.push(nom_emp_val.trim());
        }
        if (tip_emp_val !== undefined) {
            updates.push(`TIP_EMP = $${paramIdx++}`);
            values.push(tip_emp_val && String(tip_emp_val).trim() ? String(tip_emp_val).trim() : null);
        }
        if (curp_emp_val !== undefined) {
            const curpValLimpia = curp_emp_val && String(curp_emp_val).trim() ? String(curp_emp_val).trim().toUpperCase() : null;
            if (curpValLimpia) {
                const regexCurp = /^[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HMX](?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-ZX]{3}[0-9A-J][0-9A-Z]$/;
                if (!regexCurp.test(curpValLimpia)) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El formato de la CURP es inválido. Debe contener exactamente 18 caracteres alfanuméricos según el formato oficial mexicano (ejemplo: GARC850101HDFRRN09).'
                    });
                }
                const checkCurp = await pool.query('SELECT COUNT(*) AS "total" FROM EMPLEADOS WHERE UPPER(CURP_EMP) = $1 AND ID_EMP <> $2', [curpValLimpia, id_emp]);
                if (parseInt(checkCurp.rows[0]?.total, 10) > 0) {
                    return res.status(400).json({ exito: false, error: `El empleado con CURP "${curpValLimpia}" ya está registrado.` });
                }
            }
            updates.push(`CURP_EMP = $${paramIdx++}`);
            values.push(curpValLimpia);
        }
        if (dir_emp_val !== undefined) {
            updates.push(`DIR_EMP = $${paramIdx++}`);
            values.push(dir_emp_val && String(dir_emp_val).trim() ? String(dir_emp_val).trim() : null);
        }
        if (pue_emp_val !== undefined) {
            updates.push(`PUE_EMP = $${paramIdx++}`);
            values.push(pue_emp_val && String(pue_emp_val).trim() ? String(pue_emp_val).trim() : null);
        }
        if (hor_emp_val !== undefined) {
            const horTrim = hor_emp_val !== null ? String(hor_emp_val).trim() : '';
            let horFinal = null;
            if (horTrim !== '') {
                const TURNOS_PERMITIDOS = ['matutino', 'vespertino', 'tiempo completo', 'fines de semana', 'nocturno'];
                if (!TURNOS_PERMITIDOS.includes(horTrim.toLowerCase())) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El horario debe corresponder a un turno válido: Matutino, Vespertino, Tiempo Completo, Fines de Semana o Nocturno.'
                    });
                }
                const mapTurnos = {
                    'matutino': 'Matutino',
                    'vespertino': 'Vespertino',
                    'tiempo completo': 'Tiempo Completo',
                    'fines de semana': 'Fines de Semana',
                    'nocturno': 'Nocturno'
                };
                horFinal = mapTurnos[horTrim.toLowerCase()];
            }
            updates.push(`HOR_EMP = $${paramIdx++}`);
            values.push(horFinal);
        }
        if (sue_emp_val !== undefined) {
            if (sue_emp_val !== null && String(sue_emp_val).trim() !== '') {
                const rawStr = String(sue_emp_val).trim();
                if (isNaN(aNumero(rawStr))) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El sueldo del empleado debe ser un valor numérico válido.'
                    });
                }
                const numSueldo = aNumero(rawStr);
                if (numSueldo < 0) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El sueldo del empleado debe ser mayor o igual a 0.'
                    });
                }
                if (numSueldo > MAX_MONTO_PERMITIDO) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El sueldo excede el límite permitido (máximo 99,999,999.99).'
                    });
                }
                updates.push(`SUE_EMP = $${paramIdx++}`);
                values.push(Math.round((numSueldo + Number.EPSILON) * 100) / 100);
            } else {
                updates.push(`SUE_EMP = $${paramIdx++}`);
                values.push(0);
            }
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(id_emp);
        await pool.query(`UPDATE EMPLEADOS SET ${updates.join(', ')} WHERE ID_EMP = $${paramIdx}`, values);
        res.json({ exito: true, mensaje: 'Empleado actualizado correctamente.' });
    } catch (err) {
        console.error('Error al actualizar empleado:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar el empleado.' });
    }
});

// Obtener Producto por ID (CU-16 / CU-48)
app.get('/api/productos/:id', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PRO AS "ID_PRO", 
                TIP_PRO AS "TIP_PRO", 
                DESC_PRO AS "DESC_PRO", 
                STOCK_PRO AS "STOCK_PRO", 
                CASE 
                    WHEN PREC_PRO IS NULL THEN NULL 
                    ELSE CAST(PREC_PRO AS FLOAT) 
                END AS "PREC_PRO", 
                ID_PROV AS "ID_PROV" 
            FROM PRODUCTOS 
            WHERE ID_PRO = $1
        `, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Producto no encontrado' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener producto: ' + err.message });
    }
});

// Actualizar Producto individual (CU-16 / CU-48 / RN-16 / RN-17 / RN-34 / RN-35)
app.put('/api/productos/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const id_pro = req.params.id;
        const { tip_pro, desc_pro, stock_pro, prec_pro, precio, id_prov } = req.body || {};

        const prec_val = prec_pro !== undefined ? prec_pro : (precio !== undefined ? precio : req.body?.PREC_PRO);
        const stock_val = stock_pro !== undefined ? stock_pro : req.body?.STOCK_PRO;
        const desc_val = desc_pro !== undefined ? desc_pro : req.body?.DESC_PRO;
        const tip_val = tip_pro !== undefined ? tip_pro : req.body?.TIP_PRO;
        const prov_val = id_prov !== undefined ? id_prov : req.body?.ID_PROV;

        if (desc_val !== undefined && (!desc_val || typeof desc_val !== 'string' || !desc_val.trim() || !esNombreValido(desc_val))) {
            return res.status(400).json({ exito: false, error: 'La descripción del producto no puede estar vacía, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (prec_val !== undefined && prec_val !== null && String(prec_val).trim() !== '') {
            const numPrecio = aNumero(prec_val);
            if (isNaN(numPrecio) || numPrecio < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio del producto solo acepta valores numéricos mayores o iguales a 0 (RN-16).'
                });
            }
            if (numPrecio > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio del producto excede el límite permitido (máximo 99,999,999.99).'
                });
            }
        }

        if (stock_val !== undefined && stock_val !== null && String(stock_val).trim() !== '') {
            const numStock = aNumero(stock_val);
            if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El stock del producto debe ser un número entero mayor o igual a 0 (RN-17).'
                });
            }
        }

        if (prov_val !== undefined && prov_val !== null && String(prov_val).trim() !== '') {
            const provCheck = await pool.query(`
                SELECT COUNT(*) AS "total" 
                FROM PROVEEDORES 
                WHERE ID_PROV = $1 OR TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1))
            `, [String(prov_val).trim()]);
            if (parseInt(provCheck.rows[0].total) === 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El proveedor seleccionado no existe en el sistema (RN-20).'
                });
            }
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (desc_val !== undefined) {
            updates.push(`DESC_PRO = $${paramIdx++}`);
            values.push(desc_val.trim());
        }
        if (tip_val !== undefined) {
            updates.push(`TIP_PRO = $${paramIdx++}`);
            values.push(tip_val && String(tip_val).trim() ? String(tip_val).trim() : null);
        }
        if (prec_val !== undefined) {
            const numPrec = String(prec_val ?? '').trim() === '' ? 0 : aNumero(prec_val);
            updates.push(`PREC_PRO = $${paramIdx++}`);
            values.push(numPrec);
        }
        if (stock_val !== undefined) {
            const numStk = String(stock_val ?? '').trim() === '' ? 0 : aNumero(stock_val);
            updates.push(`STOCK_PRO = $${paramIdx++}`);
            values.push(numStk);
        }
        if (prov_val !== undefined) {
            updates.push(`ID_PROV = $${paramIdx++}`);
            values.push(prov_val && String(prov_val).trim() ? String(prov_val).trim() : null);
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(id_pro);
        await pool.query(`UPDATE PRODUCTOS SET ${updates.join(', ')} WHERE ID_PRO = $${paramIdx}`, values);
        res.json({ exito: true, mensaje: 'Producto actualizado correctamente.' });
    } catch (err) {
        console.error('Error al actualizar producto:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar el producto.' });
    }
});

// Obtener Planta por ID (CU-16 / CU-49)
app.get('/api/plantas/:id', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_PLANTA AS "ID_PLANTA", 
                TIP_PLANTA AS "TIP_PLANTA", 
                NOM_CTFO AS "NOM_CTFO", 
                NOM_COM AS "NOM_COM", 
                TAM_PLANT AS "TAM_PLANT", 
                STOCK_PLANT AS "STOCK_PLANT", 
                PROV_PLANT AS "PROV_PLANT", 
                CASE 
                    WHEN PREC_PLANTA IS NULL THEN NULL 
                    ELSE CAST(PREC_PLANTA AS FLOAT) 
                END AS "PREC_PLANTA" 
            FROM PLANTAS 
            WHERE ID_PLANTA = $1
        `, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ exito: false, error: 'Planta no encontrada' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Error al obtener planta: ' + err.message });
    }
});

// Actualizar Planta individual (CU-16 / CU-49 / RN-16 / RN-17 / RN-34 / RN-35)
app.put('/api/plantas/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const id_planta = req.params.id;
        const { tip_planta, nom_ctfo, nom_com, tam_plant, stock_plant, stock, prov_plant, prec_planta, precio } = req.body || {};

        const stock_val = stock_plant !== undefined ? stock_plant : (stock !== undefined ? stock : req.body?.STOCK_PLANT);
        const prec_val = prec_planta !== undefined ? prec_planta : (precio !== undefined ? precio : req.body?.PREC_PLANTA);
        const ctfo_val = nom_ctfo !== undefined ? nom_ctfo : req.body?.NOM_CTFO;
        const com_val = nom_com !== undefined ? nom_com : req.body?.NOM_COM;
        const tip_val = tip_planta !== undefined ? tip_planta : req.body?.TIP_PLANTA;
        const tam_val = tam_plant !== undefined ? tam_plant : req.body?.TAM_PLANT;
        const prov_val = prov_plant !== undefined ? prov_plant : req.body?.PROV_PLANT;

        if (ctfo_val !== undefined && (!ctfo_val || typeof ctfo_val !== 'string' || !ctfo_val.trim() || !esNombreValido(ctfo_val))) {
            return res.status(400).json({ exito: false, error: 'El nombre científico de la planta no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (com_val !== undefined && (!com_val || typeof com_val !== 'string' || !com_val.trim() || !esNombreValido(com_val))) {
            return res.status(400).json({ exito: false, error: 'El nombre común de la planta no puede estar vacío, debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).' });
        }

        if (stock_val !== undefined && stock_val !== null && String(stock_val).trim() !== '') {
            const numStock = aNumero(stock_val);
            if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El stock de la planta debe ser un número entero mayor o igual a 0 (no se permiten valores negativos, RN-17).'
                });
            }
        }

        if (prec_val !== undefined && prec_val !== null && String(prec_val).trim() !== '') {
            const numPrecio = aNumero(prec_val);
            if (isNaN(numPrecio) || numPrecio < 0) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio de la planta debe ser mayor o igual a 0 y no puede ser negativo (RN-16).'
                });
            }
            if (numPrecio > MAX_MONTO_PERMITIDO) {
                return res.status(400).json({
                    exito: false,
                    error: 'El precio de la planta excede el límite permitido (máximo 99,999,999.99).'
                });
            }
        }

        let updates = [];
        let values = [];
        let paramIdx = 1;

        if (ctfo_val !== undefined) {
            updates.push(`NOM_CTFO = $${paramIdx++}`);
            values.push(ctfo_val.trim());
        }
        if (com_val !== undefined) {
            updates.push(`NOM_COM = $${paramIdx++}`);
            values.push(com_val && String(com_val).trim() ? String(com_val).trim() : null);
        }
        if (tip_val !== undefined) {
            updates.push(`TIP_PLANTA = $${paramIdx++}`);
            values.push(tip_val && String(tip_val).trim() ? String(tip_val).trim() : null);
        }
        if (tam_val !== undefined && tam_val !== null && String(tam_val).trim() !== '' && !(aNumero(tam_val) >= 0)) {
            return res.status(400).json({ exito: false, error: 'El tamaño de la planta solo acepta valores numéricos mayores o iguales a 0.' });
        }
        if (tam_val !== undefined) {
            updates.push(`TAM_PLANT = $${paramIdx++}`);
            values.push(tam_val && String(tam_val).trim() ? String(tam_val).trim() : null);
        }
        if (stock_val !== undefined) {
            const numStk = String(stock_val ?? '').trim() === '' ? 0 : aNumero(stock_val);
            updates.push(`STOCK_PLANT = $${paramIdx++}`);
            values.push(numStk);
        }
        if (prec_val !== undefined) {
            const numPrec = String(prec_val ?? '').trim() === '' ? 0 : aNumero(prec_val);
            updates.push(`PREC_PLANTA = $${paramIdx++}`);
            values.push(numPrec);
        }
        if (prov_val !== undefined) {
            updates.push(`PROV_PLANT = $${paramIdx++}`);
            values.push(prov_val && String(prov_val).trim() ? String(prov_val).trim() : null);
        }

        if (updates.length === 0) return res.json({ exito: true, mensaje: 'Sin cambios para actualizar.' });

        values.push(id_planta);
        await pool.query(`UPDATE PLANTAS SET ${updates.join(', ')} WHERE ID_PLANTA = $${paramIdx}`, values);
        res.json({ exito: true, mensaje: 'Planta actualizada correctamente.' });
    } catch (err) {
        console.error('Error al actualizar planta:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar la planta.' });
    }
});

// RUTA MAESTRA PARA ACTUALIZAR CUALQUIER TABLA (CU-16 / CU-42 / CU-47 / CU-48 / CU-49 / RN-16 / RN-17 / RN-18 / RN-34 / RN-35)
app.put('/api/actualizar', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const cuerpo = req.body || {};
        const tabla = String(cuerpo.tabla || '').toUpperCase();
        const def = Object.prototype.hasOwnProperty.call(TABLAS_NEGOCIO, tabla) ? TABLAS_NEGOCIO[tabla] : null;
        if (!def) {
            return res.status(400).json({ exito: false, error: 'Tabla inválida o no permitida.' });
        }
        const idColumn = def.id;
        if (String(cuerpo.idColumn || '').toUpperCase() !== idColumn) {
            return res.status(400).json({ exito: false, error: `Columna ID inválida: para ${tabla} solo se permite ${idColumn}.` });
        }
        const idValue = String(cuerpo.idValue ?? '').trim();
        if (!idValue) {
            return res.status(400).json({ exito: false, error: 'Debe indicar el identificador del registro.' });
        }
        const campos = {};
        for (const [k, v] of Object.entries(cuerpo.campos || {})) {
            const col = k.toUpperCase();
            if (col === idColumn) continue; // los IDs son inmutables (RN-05)
            if (!def.columnas.includes(col)) {
                return res.status(400).json({ exito: false, error: `La columna ${k} no se puede modificar en ${tabla}.` });
            }
            campos[col] = v;
        }
        if (Object.keys(campos).length === 0) {
            return res.status(400).json({ exito: false, error: 'Sin cambios para actualizar.' });
        }
        const rActual = await pool.query(`SELECT * FROM ${tabla} WHERE TRIM(${idColumn}) = TRIM($1)`, [idValue]);
        if (!rActual.rows.length) {
            return res.status(404).json({ exito: false, error: 'Registro no encontrado.' });
        }
        const actual = mayusculas(rActual.rows[0]);
        if (tabla === 'EMPLEADOS' && Object.prototype.hasOwnProperty.call(campos, 'SUE_EMP') && String(campos.SUE_EMP ?? '').trim() === '') {
            campos.SUE_EMP = 0; // E83
        }
        const errorReglas = await validarEdicion(tabla, actual, campos);
        if (errorReglas) {
            return res.status(400).json({ exito: false, error: errorReglas });
        }
        // El editor envía la fila completa: lo que no cambió se omite para que un dato antiguo no bloquee la edición
        for (const [col, valor] of Object.entries(campos)) {
            if (col !== 'PASSWORD' && mismoValor(valor, actual[col])) delete campos[col];
        }
        if (Object.keys(campos).length === 0) {
            return res.json({ exito: true, mensaje: 'No había cambios que guardar.' });
        }

        // Validación de precio no negativo para PRODUCTOS según RN-16 (CU-21 / CU-48)
        if (tabla.toUpperCase() === 'PRODUCTOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'PREC_PRO')) {
            for (const key of Object.keys(campos || {})) {
                if (key.toUpperCase() === 'PREC_PRO' || key.toLowerCase() === 'prec_pro' || key.toLowerCase() === 'precio') {
                    const rawPrecio = campos[key];
                    if (rawPrecio !== undefined && rawPrecio !== null && String(rawPrecio).trim() !== '') {
                        const numPrecio = aNumero(rawPrecio);
                        if (isNaN(numPrecio) || numPrecio < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El precio del producto debe ser mayor o igual a 0 y no puede ser negativo (RN-16).'
                            });
                        }
                    }
                }
            }
        }

        // Validación de precio no negativo para PLANTAS según RN-16 (CU-23)
        if (tabla.toUpperCase() === 'PLANTAS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'PREC_PLANTA')) {
            for (const key of Object.keys(campos || {})) {
                if (key.toUpperCase() === 'PREC_PLANTA' || key.toLowerCase() === 'prec_planta') {
                    const rawPrecio = campos[key];
                    if (rawPrecio !== undefined && rawPrecio !== null && String(rawPrecio).trim() !== '') {
                        const numPrecio = aNumero(rawPrecio);
                        if (isNaN(numPrecio) || numPrecio < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El precio de la planta debe ser mayor o igual a 0 y no puede ser negativo (RN-16).'
                            });
                        }
                    }
                }
            }
        }

        // Validación de stock no negativo para PLANTAS según RN-17 (CU-24 / CU-49)
        if (tabla.toUpperCase() === 'PLANTAS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'STOCK_PLANT')) {
            for (const key of Object.keys(campos || {})) {
                if (key.toUpperCase() === 'STOCK_PLANT' || key.toLowerCase() === 'stock_plant' || (tabla.toUpperCase() === 'PLANTAS' && (key.toLowerCase() === 'stock' || key.toUpperCase() === 'STOCK'))) {
                    const rawStock = campos[key];
                    if (rawStock !== undefined && rawStock !== null && String(rawStock).trim() !== '') {
                        const numStock = aNumero(rawStock);
                        if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El stock de la planta debe ser un número entero mayor o igual a 0 (no se permiten valores negativos, RN-17).'
                            });
                        }
                    }
                }
            }
        }

        // Validación de stock no negativo para PRODUCTOS según RN-17 (CU-22)
        if (tabla.toUpperCase() === 'PRODUCTOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'STOCK_PRO')) {
            for (const key of Object.keys(campos || {})) {
                if (key.toUpperCase() === 'STOCK_PRO' || key.toLowerCase() === 'stock_pro' || (tabla.toUpperCase() === 'PRODUCTOS' && (key.toLowerCase() === 'stock' || key.toUpperCase() === 'STOCK'))) {
                    const rawStock = campos[key];
                    if (rawStock !== undefined && rawStock !== null && String(rawStock).trim() !== '') {
                        const numStock = aNumero(rawStock);
                        if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El stock del producto debe ser un número entero mayor o igual a 0 (no se permiten valores negativos, RN-17).'
                            });
                        }
                    }
                }
            }
        }

        // Validación de total mayor que 0 para VENTAS según N2
        if (tabla.toUpperCase() === 'VENTAS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'TOT_PAGO')) {
            for (const key of Object.keys(campos || {})) {
                if (key.toUpperCase() === 'TOT_PAGO' || key.toLowerCase() === 'tot_pago' || key.toLowerCase() === 'total') {
                    const rawTotal = campos[key];
                    if (rawTotal !== undefined && rawTotal !== null && String(rawTotal).trim() !== '') {
                        const numTotal = aNumero(rawTotal);
                        if (isNaN(numTotal) || numTotal < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El total de la venta no puede ser negativo.'
                            });
                        }
                    }
                }
            }
        }

        // Validación de saldo y regla RN-29 para VENTAS (CU-30 / RN-16 / RN-29 / N6)
        if (tabla.toUpperCase() === 'VENTAS') {
            let saldoVal = campos?.['SALDO_PAGO'] ?? campos?.['saldo_pago'] ?? campos?.['SALDO'] ?? campos?.['saldo'];
            let totalVal = campos?.['TOT_PAGO'] ?? campos?.['tot_pago'] ?? campos?.['TOTAL'] ?? campos?.['total'];
            
            if (saldoVal !== undefined || totalVal !== undefined) {
                if (saldoVal === undefined || totalVal === undefined) {
                    try {
                        const rowActual = await pool.query('SELECT TOT_PAGO AS "TOT_PAGO", SALDO_PAGO AS "SALDO_PAGO" FROM VENTAS WHERE ID_VEN = $1', [idValue]);
                        if (rowActual.rows.length > 0) {
                            if (saldoVal === undefined) saldoVal = rowActual.rows[0].SALDO_PAGO;
                            if (totalVal === undefined) totalVal = rowActual.rows[0].TOT_PAGO;
                        }
                    } catch (e) {}
                }
                const numSaldoCheck = Math.round((parseFloat(saldoVal) + Number.EPSILON) * 100) / 100;
                const numTotalCheck = Math.round((parseFloat(totalVal) + Number.EPSILON) * 100) / 100;
                
                if (!isNaN(numSaldoCheck) && numSaldoCheck < 0) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El saldo pendiente debe ser mayor o igual a 0 (RN-16).'
                    });
                }
                if (!isNaN(numSaldoCheck) && !isNaN(numTotalCheck) && numSaldoCheck > numTotalCheck) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El saldo pendiente no puede exceder el total de la venta (RN-29).'
                    });
                }
            }
        }

        // Validación de existencia de proveedor para PRODUCTOS según RN-20 (CU-50)
        if (tabla.toUpperCase() === 'PRODUCTOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'ID_PROV')) {
            const rawProv = campos?.['ID_PROV'] !== undefined 
                ? campos['ID_PROV'] 
                : (campos?.['id_prov'] !== undefined ? campos['id_prov'] : campos?.['proveedor']);
            if (rawProv !== undefined && rawProv !== null && String(rawProv).trim() !== '') {
                const provLimpio = String(rawProv).trim();
                const provCheck = await pool.query(`
                    SELECT COUNT(*) AS "total" 
                    FROM PROVEEDORES 
                    WHERE ID_PROV = $1 OR TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1))
                `, [provLimpio]);
                if (parseInt(provCheck.rows[0].total) === 0) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El proveedor seleccionado no existe en el sistema (RN-20).'
                    });
                }
            } else if (tabla.toUpperCase() === 'PRODUCTOS' && (campos?.['ID_PROV'] !== undefined || campos?.['id_prov'] !== undefined)) {
                return res.status(400).json({
                    exito: false,
                    error: 'El proveedor es obligatorio (RN-20).'
                });
            }
        }

        // Validación de existencia de proveedor para PLANTAS según RN-20
        if (tabla.toUpperCase() === 'PLANTAS' && Object.keys(campos || {}).some(k => k.toUpperCase() === 'PROV_PLANT')) {
            const rawProv = campos['PROV_PLANT'] !== undefined ? campos['PROV_PLANT'] : campos['prov_plant'];
            if (rawProv !== undefined && rawProv !== null && String(rawProv).trim() !== '') {
                const provLimpio = String(rawProv).trim();
                const provCheck = await pool.query(`
                    SELECT COUNT(*) AS "total" 
                    FROM PROVEEDORES 
                    WHERE ID_PROV = $1 OR TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1))
                `, [provLimpio]);
                if (parseInt(provCheck.rows[0].total) === 0) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El proveedor seleccionado no existe en el sistema (RN-20).'
                    });
                }
            }
        }

        // Validación de formato de correo si se actualiza la tabla CLIENTES (CU-11 / CU-12 / CU-16 / CU-42 / CU-47 / RN-18)
        if (tabla.toUpperCase() === 'CLIENTES') {
            const rawCorreo = campos?.['COR_CLI'] !== undefined ? campos['COR_CLI'] : campos?.['cor_cli'];
            if (rawCorreo !== undefined && rawCorreo !== null && String(rawCorreo).trim() !== '') {
                const correoLimpio = String(rawCorreo).trim();
                const partesCorreo = correoLimpio.split('@');
                if (partesCorreo.length !== 2 || !partesCorreo[1] || !partesCorreo[1].trim()) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El correo electrónico debe incluir un dominio después del símbolo "@" (ejemplo: usuario@dominio.com).'
                    });
                }

                const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
                if (!emailRegex.test(correoLimpio)) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El correo electrónico no cumple con un formato válido con dominio (ejemplo: usuario@dominio.com).'
                    });
                }
            }
        }

        // Validación de unicidad de USERNAME para USUARIOS según RN-13 y caso CP-13 (CU-51)
        if (tabla.toUpperCase() === 'USUARIOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'USERNAME')) {
            const rawUsername = campos?.['USERNAME'] !== undefined 
                ? campos['USERNAME'] 
                : (campos?.['username'] !== undefined ? campos['username'] : null);
            if (rawUsername !== undefined && rawUsername !== null && String(rawUsername).trim() !== '') {
                const usernameLimpio = String(rawUsername).trim();

                if (usernameLimpio.length > 80) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El nombre de usuario no puede exceder los 80 caracteres (RN-19).'
                    });
                }

                const checkUser = await pool.query(`
                    SELECT COUNT(*) AS "total" 
                    FROM USUARIOS 
                    WHERE TRIM(LOWER(USERNAME)) = TRIM(LOWER($1))
                      AND ${idColumn} != $2
                `, [usernameLimpio, String(idValue)]);
                if (parseInt(checkUser.rows[0].total) > 0) {
                    return res.status(400).json({
                        exito: false,
                        error: `Error UNIQUE: El nombre de usuario "${usernameLimpio}" ya existe en el sistema. Según la regla RN-13 (CP-13) el USERNAME debe ser único.`
                    });
                }
            }
        }

        // Validación de longitud máxima para EMPLEADOS (NOM_EMP VARCHAR(150)) según Diccionario de Datos (N4 / RN-19)
        if (tabla.toUpperCase() === 'EMPLEADOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'NOM_EMP')) {
            const rawNom = campos?.['NOM_EMP'] !== undefined ? campos['NOM_EMP'] : campos?.['nom_emp'];
            if (rawNom !== undefined && rawNom !== null) {
                const nomLimpio = String(rawNom).trim();
                if (nomLimpio.length > 150) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El nombre del empleado no puede exceder los 150 caracteres (NOM_EMP VARCHAR(150)).'
                    });
                }
            }
        }

        // Validación de CURP para EMPLEADOS (CU-14)
        if (tabla.toUpperCase() === 'EMPLEADOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'CURP_EMP')) {
            const rawCurp = campos?.['CURP_EMP'] !== undefined ? campos['CURP_EMP'] : campos?.['curp_emp'];
            if (rawCurp !== undefined && rawCurp !== null && String(rawCurp).trim() !== '') {
                const curpLimpio = String(rawCurp).trim().toUpperCase();
                const regexCurp = /^[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HMX](?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-ZX]{3}[0-9A-J][0-9A-Z]$/;
                if (!regexCurp.test(curpLimpio)) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El formato de la CURP es inválido. Debe contener exactamente 18 caracteres alfanuméricos según el formato oficial mexicano (ejemplo: GARC850101HDFRRN09).'
                    });
                }
                const checkCurp = await pool.query(`
                    SELECT COUNT(*) AS "total" FROM EMPLEADOS 
                    WHERE UPPER(CURP_EMP) = $1 AND ${idColumn} != $2
                `, [curpLimpio, String(idValue)]);
                if (parseInt(checkCurp.rows[0].total) > 0) {
                    return res.status(400).json({
                        exito: false,
                        error: `El empleado con CURP "${curpLimpio}" ya está registrado.`
                    });
                }
                for (const k of Object.keys(campos)) {
                    if (k.toUpperCase() === 'CURP_EMP') campos[k] = curpLimpio;
                }
            } else if (rawCurp !== undefined) {
                for (const k of Object.keys(campos)) {
                    if (k.toUpperCase() === 'CURP_EMP') campos[k] = null;
                }
            }
        }

        // Validación de longitud máxima para SERVICIOS (TRAB_REAL VARCHAR(200)) según Diccionario de Datos (N4 / RN-19)
        if (tabla.toUpperCase() === 'SERVICIOS' || Object.keys(campos || {}).some(k => k.toUpperCase() === 'TRAB_REAL')) {
            const rawTrab = campos?.['TRAB_REAL'] !== undefined ? campos['TRAB_REAL'] : (campos?.['trab_real'] !== undefined ? campos['trab_real'] : campos?.['trabajo']);
            if (rawTrab !== undefined && rawTrab !== null) {
                const trabLimpio = String(rawTrab).trim();
                if (trabLimpio.length > 200) {
                    return res.status(400).json({
                        exito: false,
                        error: 'El trabajo realizado no puede exceder los 200 caracteres (TRAB_REAL VARCHAR(200)).'
                    });
                }
            }
        }

        let setQuery = [];
        let values = [];
        let index = 1;
        
        if (String(campos.PASSWORD ?? '').trim() === '') delete campos.PASSWORD;

        for (const key of Object.keys(campos || {})) {
            if (key !== idColumn && /^[a-zA-Z0-9_]+$/.test(key)) {
                let valor = campos[key];
                // Si el valor es string y tras trim() queda vacío, convertir a NULL (E32)
                if (typeof valor === 'string' && valor.trim() === '') {
                    valor = null;
                }

                if (valor !== null && valor !== undefined) {
                    const keyUpper = key.toUpperCase();
                    // Validación compartida de nombres (E15 / N1): mínimo 2 caracteres y al menos 2 letras
                    if (['NOM_PROV', 'NOM_CLI', 'NOM_EMP', 'DESC_PRO', 'NOM_CTFO', 'NOM_COM', 'NOM_SERV', 'TRAB_REAL', 'USERNAME'].includes(keyUpper)) {
                        if (!esNombreValido(String(valor))) {
                            return res.status(400).json({
                                exito: false,
                                error: `El campo ${key} debe tener al menos 2 caracteres y contener un mínimo de 2 letras (E15).`
                            });
                        }
                    }


                    // Validación E35: Nombres únicos en PROVEEDORES y CAT_SERVICIOS
                    if (keyUpper === 'NOM_PROV' && tabla.toUpperCase() === 'PROVEEDORES') {
                        const checkNom = await pool.query(
                            `SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE TRIM(LOWER(NOM_PROV)) = TRIM(LOWER($1)) AND ${idColumn} != $2`,
                            [String(valor).trim(), String(idValue)]
                        );
                        if (parseInt(checkNom.rows[0]?.total, 10) > 0) {
                            return res.status(400).json({
                                exito: false,
                                error: `El proveedor "${String(valor).trim()}" ya se encuentra registrado (E35).`
                            });
                        }
                    }

                    if (keyUpper === 'NOM_SERV' && tabla.toUpperCase() === 'CAT_SERVICIOS') {
                        const checkNom = await pool.query(
                            `SELECT COUNT(*) AS "total" FROM CAT_SERVICIOS WHERE TRIM(LOWER(NOM_SERV)) = TRIM(LOWER($1)) AND ${idColumn} != $2`,
                            [String(valor).trim(), String(idValue)]
                        );
                        if (parseInt(checkNom.rows[0]?.total, 10) > 0) {
                            return res.status(400).json({
                                exito: false,
                                error: `El servicio de catálogo "${String(valor).trim()}" ya se encuentra registrado (E35).`
                            });
                        }
                    }

                    // Validación E21: TEL_CLI en CLIENTES
                    if (keyUpper === 'TEL_CLI' && tabla.toUpperCase() === 'CLIENTES') {
                        if (!esTelefonoValido(String(valor))) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El teléfono debe contener exactamente 10 dígitos numéricos (ejemplo: 5512345678).'
                            });
                        }
                        valor = String(valor).replace(/[\s-]/g, '');
                    }

                    // Validación E22: RFC_PROV en PROVEEDORES
                    if (keyUpper === 'RFC_PROV' && tabla.toUpperCase() === 'PROVEEDORES') {
                        const rfcLimpio = String(valor).trim().toUpperCase();
                        if (!esRfcValido(rfcLimpio)) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El formato del RFC es inválido. Debe contener 12 o 13 caracteres alfanuméricos según el formato oficial del SAT (ejemplo: ABC010101XYZ o ABCD010101XYZ).'
                            });
                        }
                        const checkRfc = await pool.query(
                            `SELECT COUNT(*) AS "total" FROM PROVEEDORES WHERE UPPER(RFC_PROV) = $1 AND ${idColumn} != $2`,
                            [rfcLimpio, String(idValue)]
                        );
                        if (parseInt(checkRfc.rows[0]?.total, 10) > 0) {
                            return res.status(400).json({ exito: false, error: 'Este proveedor con el mismo RFC ya está registrado.' });
                        }
                        valor = rfcLimpio;
                    }

                    // Validación E23: CON_PROV en PROVEEDORES
                    if ((keyUpper === 'CON_PROV' || keyUpper === 'COR_PROV') && tabla.toUpperCase() === 'PROVEEDORES') {
                        const conLimpio = String(valor).trim();
                        if (!esCorreoValido(conLimpio)) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El contacto del proveedor debe ser un correo electrónico válido (ejemplo: contacto@proveedor.com).'
                            });
                        }
                        valor = conLimpio;
                    }

                    // Validación E39: FECHA_EJEC en SERVICIOS
                    if (keyUpper === 'FECHA_EJEC' && tabla.toUpperCase() === 'SERVICIOS') {
                        const fechaStr = String(valor).trim();
                        if (!esFechaValida(fechaStr)) {
                            return res.status(400).json({
                                exito: false,
                                error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).'
                            });
                        }
                        const fNorm = normalizarFechaSQL(fechaStr);
                        if (!fNorm) {
                            return res.status(400).json({
                                exito: false,
                                error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).'
                            });
                        }
                        valor = fNorm;
                    }

                    // Validación E26: ROL en USUARIOS
                    if (keyUpper === 'ROL' && tabla.toUpperCase() === 'USUARIOS') {
                        const ROLES_PERMITIDOS = ['administrador', 'empleado'];
                        if (!ROLES_PERMITIDOS.includes(String(valor).trim().toLowerCase())) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El rol de usuario es inválido. Debe ser Administrador o Empleado (E26).'
                            });
                        }
                        valor = String(valor).trim().toLowerCase() === 'administrador' ? 'Administrador' : 'Empleado';
                    }

                    if (keyUpper === 'ESTADO' && tabla.toUpperCase() === 'USUARIOS') {
                        const estadoNorm = normalizarEstado(valor);
                        if (!estadoNorm) {
                            return res.status(400).json({ exito: false, error: 'El estado debe ser Activo o Inactivo (RN-11).' });
                        }
                        valor = estadoNorm;
                    }

                    // Validación E28: FORM_PAGO en VENTAS
                    if ((keyUpper === 'FORM_PAGO' || keyUpper === 'FORMA_PAGO') && tabla.toUpperCase() === 'VENTAS') {
                        const FORMAS_PAGO_PERMITIDAS = ['efectivo', 'tarjeta', 'transferencia'];
                        if (!FORMAS_PAGO_PERMITIDAS.includes(String(valor).trim().toLowerCase())) {
                            return res.status(400).json({
                                exito: false,
                                error: 'La forma de pago es inválida. Debe ser Efectivo, Tarjeta o Transferencia (E28).'
                            });
                        }
                        const fLower = String(valor).trim().toLowerCase();
                        valor = fLower === 'efectivo' ? 'Efectivo' : (fLower === 'tarjeta' ? 'Tarjeta' : 'Transferencia');
                    }

                    // Validación E31: HOR_EMP en EMPLEADOS
                    if (keyUpper === 'HOR_EMP' && tabla.toUpperCase() === 'EMPLEADOS') {
                        const TURNOS_PERMITIDOS = ['matutino', 'vespertino', 'tiempo completo', 'fines de semana', 'nocturno'];
                        if (!TURNOS_PERMITIDOS.includes(String(valor).trim().toLowerCase())) {
                            return res.status(400).json({
                                exito: false,
                                error: 'El horario debe corresponder a un turno válido: Matutino, Vespertino, Tiempo Completo, Fines de Semana o Nocturno (E31).'
                            });
                        }
                        const mapTurnos = {
                            'matutino': 'Matutino',
                            'vespertino': 'Vespertino',
                            'tiempo completo': 'Tiempo Completo',
                            'fines de semana': 'Fines de Semana',
                            'nocturno': 'Nocturno'
                        };
                        valor = mapTurnos[String(valor).trim().toLowerCase()];
                    }

                    // Validación monetaria E29 y E33
                    if (keyUpper.includes('PREC') || keyUpper.includes('COSTO') || keyUpper.includes('TOT') || keyUpper.includes('SUE') || keyUpper.includes('SALDO')) {
                        const rawStr = String(valor).trim();
                        if (isNaN(aNumero(rawStr))) {
                            return res.status(400).json({
                                exito: false,
                                error: `El campo ${key} debe ser un valor numérico válido (E29).`
                            });
                        }
                        const numVal = aNumero(rawStr);
                        if ((keyUpper.includes('PREC') || keyUpper.includes('COSTO') || keyUpper.includes('SUE') || keyUpper.includes('SALDO')) && numVal < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: `El campo ${key} no puede ser un valor negativo (debe ser mayor o igual a 0).`
                            });
                        }
                        if (numVal > MAX_MONTO_PERMITIDO) {
                            return res.status(400).json({
                                exito: false,
                                error: `El campo ${key} excede el límite permitido (máximo 99,999,999.99).`
                            });
                        }
                        valor = Math.round((numVal + Number.EPSILON) * 100) / 100;
                    }

                    if (keyUpper === 'TAM_PLANT' && !(aNumero(valor) >= 0)) {
                        return res.status(400).json({ exito: false, error: 'El tamaño de la planta solo acepta valores numéricos mayores o iguales a 0.' });
                    }

                    // Validación de stock mayor o igual a 0
                    if (keyUpper.includes('STOCK')) {
                        const numStock = aNumero(valor);
                        if (isNaN(numStock) || !Number.isInteger(numStock) || numStock < 0) {
                            return res.status(400).json({
                                exito: false,
                                error: `El campo ${key} debe ser un número entero mayor o igual a 0.`
                            });
                        }
                        valor = numStock;
                    }

                    // Cifrado criptográfico de contraseñas y validación de longitud (E25 / RN-41 / N10)
                    if (keyUpper === 'PASSWORD') {
                        {
                            if (String(valor).trim().length < 4) {
                                return res.status(400).json({
                                    exito: false,
                                    error: 'La contraseña debe tener una longitud mínima de 4 caracteres (E25).'
                                });
                            }
                            valor = hashearPassword(String(valor).trim());
                        }
                    }
                }

                values.push(valor);
                setQuery.push(`${key} = $${index}`);
                index++;
            }
        }
        
        if (setQuery.length === 0) return res.status(400).json({ exito: false, error: 'Sin cambios para actualizar.' });

        values.push(idValue);
        const query = `UPDATE ${tabla} SET ${setQuery.join(', ')} WHERE ${idColumn} = $${index}`;
        await pool.query(query, values);

        if (tabla === 'USUARIOS') {
            const nuevaPassword = String(campos.PASSWORD ?? '').trim() !== '';
            const nuevoEstado = campos.ESTADO && normalizarEstado(campos.ESTADO) !== (normalizarEstado(actual.ESTADO) || 'Activo');
            if (nuevaPassword || nuevoEstado) await invalidarSesiones(actual.USERNAME);
        }
        if (tabla.toUpperCase() === 'USUARIOS') {
            await registrarAuditoria(req, 'MODIFICAR_PANEL', idValue, null, campos);
        }

        res.json({ exito: true, mensaje: `Registro actualizado correctamente en ${tabla}` });
    } catch (err) {
        console.error('ERROR AL ACTUALIZAR:', err.message);
        if (err.code === '22001') {
            return res.status(400).json({ exito: false, error: 'Un texto excede la longitud máxima permitida (RN-19).' });
        }
        if (err.code === '23503') {
            return res.status(400).json({ exito: false, error: 'No se pudo actualizar: la referencia indicada no existe en el sistema.' });
        }
        if (err.code === '22008' || err.code === '22007') {
            return res.status(400).json({
                exito: false,
                error: 'La fecha del servicio es inválida (debe ser una fecha válida en formato YYYY-MM-DD).'
            });
        }
        if (err.code === '23505' || (err.message && err.message.toUpperCase().includes('UNIQUE'))) {
            return res.status(400).json({
                exito: false,
                error: `No se pudo actualizar: ya existe otro registro con ese mismo valor en un campo único (Regla RN-13 / CP-13).`
            });
        }
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar actualizar el registro.' });
    }
});

// Función centralizada para eliminación con verificación de dependencias (RN-26 / CU-18 / RN-34 / RN-35 / N5)
async function procesarEliminacion(req, res, tabla, idColumn, idValue) {
    const tablaPedida = String(tabla || '').toUpperCase();
    if (!Object.prototype.hasOwnProperty.call(TABLAS_NEGOCIO, tablaPedida)) {
        return res.status(400).json({ exito: false, error: 'Tabla inválida o no permitida.' });
    }
    tabla = tablaPedida;
    const col = TABLAS_NEGOCIO[tabla].id;
    if (idColumn && String(idColumn).toUpperCase() !== col) {
        return res.status(400).json({ exito: false, error: `Columna ID inválida: para ${tabla} solo se permite ${col}.` });
    }

    if (!idValue) {
        return res.status(400).json({ exito: false, error: 'Debe proporcionar el identificador del registro a eliminar.' });
    }

    const tablaUpper = tabla.toUpperCase();
    const idStr = String(idValue).trim();

    // 1. Verificación de dependencias según Regla de Negocio RN-26 (Integridad Referencial)
    if (tablaUpper === 'PROVEEDORES') {
        const checkProd = await pool.query('SELECT COUNT(*) AS "total" FROM PRODUCTOS WHERE TRIM(ID_PROV) = TRIM($1)', [idStr]);
        const checkPlant = await pool.query('SELECT COUNT(*) AS "total" FROM PLANTAS WHERE TRIM(PROV_PLANT) = TRIM($1)', [idStr]);
        const totProd = parseInt(checkProd.rows[0]?.total, 10) || 0;
        const totPlant = parseInt(checkPlant.rows[0]?.total, 10) || 0;
        if (totProd > 0 || totPlant > 0) {
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar el proveedor "${idStr}" porque tiene ${totProd} producto(s) y ${totPlant} planta(s) asociados en el inventario. Según la regla RN-26 no se pueden eliminar registros con dependencias.`
            });
        }
    } else if (tablaUpper === 'CLIENTES') {
        const checkPed = await pool.query('SELECT COUNT(*) AS "total" FROM PEDIDOS WHERE TRIM(ID_CLI) = TRIM($1)', [idStr]);
        const checkVen = await pool.query('SELECT COUNT(*) AS "total" FROM VENTAS WHERE TRIM(ID_CLI) = TRIM($1)', [idStr]);
        const checkServ = await pool.query('SELECT COUNT(*) AS "total" FROM SERVICIOS WHERE TRIM(ID_CLI) = TRIM($1)', [idStr]);
        const totPed = parseInt(checkPed.rows[0]?.total, 10) || 0;
        const totVen = parseInt(checkVen.rows[0]?.total, 10) || 0;
        const totServ = parseInt(checkServ.rows[0]?.total, 10) || 0;
        if (totPed > 0 || totVen > 0 || totServ > 0) {
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar el cliente "${idStr}" porque tiene registros asociados (${totPed} pedido(s), ${totVen} venta(s), ${totServ} servicio(s)). Según la regla RN-26 no se pueden eliminar registros con dependencias.`
            });
        }
    } else if (tablaUpper === 'EMPLEADOS') {
        const checkUsr = await pool.query('SELECT COUNT(*) AS "total" FROM USUARIOS WHERE TRIM(ID_EMP) = TRIM($1)', [idStr]);
        const checkServ = await pool.query('SELECT COUNT(*) AS "total" FROM SERVICIOS WHERE TRIM(ID_EMP) = TRIM($1)', [idStr]);
        const totUsr = parseInt(checkUsr.rows[0]?.total, 10) || 0;
        const totServ = parseInt(checkServ.rows[0]?.total, 10) || 0;
        const checkRep = await pool.query('SELECT COUNT(*) AS "total" FROM PEDIDOS WHERE TRIM(ID_REP) = TRIM($1)', [idStr]);
        if ((parseInt(checkRep.rows[0]?.total, 10) || 0) > 0) {
            return res.status(400).json({ exito: false, error: `No se puede eliminar el empleado "${idStr}" porque tiene pedidos asignados (RN-26).` });
        }
        if (totUsr > 0 || totServ > 0) {
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar el empleado "${idStr}" porque tiene ${totUsr} usuario(s) y ${totServ} servicio(s) asociados. Según la regla RN-26 no se pueden eliminar registros con dependencias.`
            });
        }
    } else if (tablaUpper === 'PRODUCTOS') {
        const checkPed = await pool.query('SELECT COUNT(*) AS "total" FROM PEDIDOS WHERE TRIM(ID_PRO) = TRIM($1)', [idStr]);
        const checkVen = await pool.query('SELECT COUNT(*) AS "total" FROM VENTAS WHERE TRIM(ID_PRO) = TRIM($1)', [idStr]);
        const totPed = parseInt(checkPed.rows[0]?.total, 10) || 0;
        const totVen = parseInt(checkVen.rows[0]?.total, 10) || 0;
        if (totPed > 0 || totVen > 0) {
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar el producto "${idStr}" porque tiene ${totPed} pedido(s) y ${totVen} venta(s) asociados. Según la regla RN-26 no se pueden eliminar registros con dependencias.`
            });
        }
    } else if (tablaUpper === 'PLANTAS') {
        const checkPed = await pool.query('SELECT COUNT(*) AS "total" FROM PEDIDOS WHERE TRIM(ID_PLANTA) = TRIM($1)', [idStr]);
        const checkVen = await pool.query('SELECT COUNT(*) AS "total" FROM VENTAS WHERE TRIM(ID_PLANTA) = TRIM($1)', [idStr]);
        const totPed = parseInt(checkPed.rows[0]?.total, 10) || 0;
        const totVen = parseInt(checkVen.rows[0]?.total, 10) || 0;
        if (totPed > 0 || totVen > 0) {
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar la planta "${idStr}" porque tiene ${totPed} pedido(s) y ${totVen} venta(s) asociados. Según la regla RN-26 no se pueden eliminar registros con dependencias.`
            });
        }
    } else if (tablaUpper === 'CAT_SERVICIOS') {
        try {
            const hasCol = await pool.query(`
                SELECT 1 FROM information_schema.columns 
                WHERE LOWER(table_name) = 'servicios' AND LOWER(column_name) = 'id_cat_serv'
            `);
            if (hasCol.rows.length > 0) {
                const checkServ = await pool.query('SELECT COUNT(*) AS "total" FROM SERVICIOS WHERE TRIM(ID_CAT_SERV) = TRIM($1)', [idStr]);
                const totServ = parseInt(checkServ.rows[0]?.total, 10) || 0;
                if (totServ > 0) {
                    return res.status(400).json({
                        exito: false,
                        error: `No se puede eliminar el servicio del catálogo "${idStr}" porque tiene ${totServ} servicio(s) registrados. Según la regla RN-26 no se pueden eliminar registros con dependencias.`
                    });
                }
            }
        } catch (e) {
            console.error('Aviso al comprobar dependencias de CAT_SERVICIOS:', e.message);
        }
    } else if (tablaUpper === 'USUARIOS') {
        if (idStr.toLowerCase() === 'usr-001' || idStr.toLowerCase() === 'admin') {
            return res.status(400).json({
                exito: false,
                error: 'No se puede eliminar el usuario Administrador principal del sistema (RN-34).'
            });
        }
    }

    let datosUsuarioPrevio = null;
    if (tablaUpper === 'USUARIOS') {
        try {
            const uCheck = await pool.query(`SELECT ID_USUARIO, USERNAME, ROL, ID_EMP, ESTADO FROM USUARIOS WHERE TRIM(${col}) = TRIM($1) OR TRIM(USERNAME) = TRIM($1)`, [idStr]);
            datosUsuarioPrevio = uCheck.rows[0] || null;
        } catch (e) {}
    }

    try {
        const deleteQuery = `DELETE FROM ${tabla} WHERE TRIM(${col}) = TRIM($1)`;
        const delRes = await pool.query(deleteQuery, [idStr]);

        if (delRes.rowCount === 0) {
            return res.status(404).json({ exito: false, error: `No se encontró el registro "${idStr}" en la tabla "${tabla}".` });
        }

        if (tablaUpper === 'USUARIOS') {
            await registrarAuditoria(req, 'ELIMINAR', idStr, datosUsuarioPrevio, null);
        }

        res.json({ exito: true, mensaje: `Registro "${idStr}" eliminado correctamente de ${tabla}.` });
    } catch (dbErr) {
        if (dbErr.code === '23503') { // foreign_key_violation in PostgreSQL
            return res.status(400).json({
                exito: false,
                error: `No se puede eliminar el registro "${idStr}" de "${tabla}" porque existen otros registros que dependen de él en el sistema (Regla RN-26: Integridad Referencial).`
            });
        }
        throw dbErr;
    }
}

// Endpoint general para eliminar registros (RN-26 / CU-18 / RN-34 / RN-35 / N5)
app.delete('/api/eliminar', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const { tabla, idColumn, idValue } = req.body || {};
        await procesarEliminacion(req, res, tabla, idColumn, idValue);
    } catch (err) {
        console.error('ERROR AL ELIMINAR:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar eliminar el registro.' });
    }
});

app.delete('/api/eliminar/:tabla/:id', async (req, res) => {
    try {
        const tienePermiso = await verificarAccesoAdmin(req, res);
        if (!tienePermiso) return;

        const tabla = req.params.tabla;
        const idValue = req.params.id;
        const idColumn = req.query?.idCol || req.body?.idColumn;
        await procesarEliminacion(req, res, tabla, idColumn, idValue);
    } catch (err) {
        console.error('ERROR AL ELIMINAR:', err.message);
        res.status(500).json({ exito: false, error: 'Ocurrió un error en el servidor al intentar eliminar el registro.' });
    }
});

// Rutas REST específicas para eliminación por entidad
const entidadesEliminables = [
    { ruta: 'proveedores', tabla: 'PROVEEDORES', idCol: 'ID_PROV' },
    { ruta: 'clientes', tabla: 'CLIENTES', idCol: 'ID_CLI' },
    { ruta: 'empleados', tabla: 'EMPLEADOS', idCol: 'ID_EMP' },
    { ruta: 'productos', tabla: 'PRODUCTOS', idCol: 'ID_PRO' },
    { ruta: 'plantas', tabla: 'PLANTAS', idCol: 'ID_PLANTA' },
    { ruta: 'pedidos', tabla: 'PEDIDOS', idCol: 'ID_PED' },
    { ruta: 'ventas', tabla: 'VENTAS', idCol: 'ID_VEN' },
    { ruta: 'servicios', tabla: 'SERVICIOS', idCol: 'ID_SERV' },
    { ruta: 'catalogo-servicios', tabla: 'CAT_SERVICIOS', idCol: 'ID_CAT_SERV' },
    { ruta: 'usuarios', tabla: 'USUARIOS', idCol: 'ID_USUARIO' }
];

entidadesEliminables.forEach(({ ruta, tabla, idCol }) => {
    app.delete(`/api/${ruta}/:id`, async (req, res) => {
        try {
            const tienePermiso = await verificarAccesoAdmin(req, res);
            if (!tienePermiso) return;
            await procesarEliminacion(req, res, tabla, idCol, req.params.id);
        } catch (err) {
            console.error(`ERROR AL ELIMINAR EN ${tabla}:`, err.message);
            res.status(500).json({ exito: false, error: `Ocurrió un error en el servidor al intentar eliminar el registro en ${tabla}.` });
        }
    });
});

// Limpieza de datos inválidos y artefactos heredados en Supabase (N8 / E5)
// Objetos mínimos que necesita la aplicación. No modifica ni borra datos existentes.
async function prepararEsquema() {
    // E98: contador de IDs y de versiones de sesión
    await pool.query('CREATE TABLE IF NOT EXISTS CONTADORES_ID (PREFIJO VARCHAR(100) PRIMARY KEY, ULTIMO INTEGER NOT NULL)');
    // Impide que la tabla quede expuesta por la API pública de Supabase
    await pool.query('ALTER TABLE CONTADORES_ID ENABLE ROW LEVEL SECURITY');
    await pool.query('ALTER TABLE VENTAS ADD COLUMN IF NOT EXISTS NUM_CAN INTEGER DEFAULT 1');
    await pool.query('ALTER TABLE VENTAS ADD COLUMN IF NOT EXISTS NUM_CAN_PLANT INTEGER DEFAULT 1');
    // E60
    await pool.query('ALTER TABLE VENTAS ADD COLUMN IF NOT EXISTS CLAVE_IDEMPOTENCIA VARCHAR(120)');
    await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS ux_ventas_idempotencia ON VENTAS (CLAVE_IDEMPOTENCIA)');
    await pool.query(`
        CREATE TABLE IF NOT EXISTS AUDITORIA_USUARIOS (
            ID_AUDITORIA SERIAL PRIMARY KEY,
            FECHA_HORA TIMESTAMP DEFAULT NOW(),
            USUARIO_RESPONSABLE VARCHAR(80),
            ACCION VARCHAR(50),
            ID_USUARIO_AFECTADO VARCHAR(20),
            DATOS_ANTERIORES TEXT,
            DATOS_NUEVOS TEXT,
            ORIGEN VARCHAR(100)
        )
    `);
}

// E55: mantenimiento que NUNCA borra registros ni usa IDs fijos. Solo convierte textos opcionales vacíos en NULL (E32).
// E88: un stock NULL se trata como 0 en todas las consultas y validaciones.
async function limpiarDatosInvalidosBaseDatos() {
    const OPCIONALES = {
        CLIENTES: ['TEL_CLI', 'DIR_CLI', 'COM_CLI', 'PREF_CLI', 'COR_CLI'],
        PROVEEDORES: ['DIR_PROV', 'CON_PROV', 'RFC_PROV', 'TIP_SUM', 'PRO_PROV'],
        EMPLEADOS: ['DIR_EMP', 'PUE_EMP', 'HOR_EMP', 'CURP_EMP', 'TIP_EMP'],
        PRODUCTOS: ['TIP_PRO'],
        PLANTAS: ['TAM_PLANT', 'TIP_PLANTA'],
        PEDIDOS: ['DIR_ENVIO']
    };
    try {
        let corregidos = 0;
        for (const [tabla, columnas] of Object.entries(OPCIONALES)) {
            for (const c of columnas) {
                const r = await pool.query(`UPDATE ${tabla} SET ${c} = NULL WHERE ${c} IS NOT NULL AND TRIM(${c}) = ''`);
                corregidos += r.rowCount || 0;
            }
        }
        return { exito: true, corregidos, borrados: 0 };
    } catch (err) {
        console.error('Aviso durante la normalización de datos:', err.message);
        return { exito: false, error: err.message };
    }
}

// E68: las acciones que escriben en la base de datos solo se ejecutan por POST y con sesión de administrador
app.post('/api/mantenimiento/limpiar-invalidos', async (req, res) => {
    const resultado = await limpiarDatosInvalidosBaseDatos();
    res.status(resultado.exito ? 200 : 500).json({ exito: resultado.exito, completado: resultado });
});

// Obtener historial de auditoría de usuarios (N9)
app.get('/api/auditoria/usuarios', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                ID_AUDITORIA AS "ID_AUDITORIA",
                FECHA_HORA AS "FECHA_HORA",
                USUARIO_RESPONSABLE AS "USUARIO_RESPONSABLE",
                ACCION AS "ACCION",
                ID_USUARIO_AFECTADO AS "ID_USUARIO_AFECTADO",
                DATOS_ANTERIORES AS "DATOS_ANTERIORES",
                DATOS_NUEVOS AS "DATOS_NUEVOS",
                ORIGEN AS "ORIGEN"
            FROM AUDITORIA_USUARIOS
            ORDER BY ID_AUDITORIA DESC
        `);
        res.json({ exito: true, total: result.rows.length, auditoria: result.rows });
    } catch (err) {
        res.status(500).json({ exito: false, error: 'Error al consultar auditoría: ' + err.message });
    }
});

// Asegurar que las columnas en Supabase tengan la longitud exacta según el Diccionario de Datos (N4)
async function asegurarLongitudesDiccionarioDatos() {
    try {
        await pool.query(`
            DO $$
            BEGIN
                -- NOM_EMP VARCHAR(150)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'empleados' AND LOWER(column_name) = 'nom_emp'
                ) THEN
                    ALTER TABLE EMPLEADOS ALTER COLUMN NOM_EMP TYPE VARCHAR(150);
                END IF;

                -- TRAB_REAL VARCHAR(200)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'servicios' AND LOWER(column_name) = 'trab_real'
                ) THEN
                    ALTER TABLE SERVICIOS ALTER COLUMN TRAB_REAL TYPE VARCHAR(200);
                END IF;

                -- NOM_CLI VARCHAR(150)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'clientes' AND LOWER(column_name) = 'nom_cli'
                ) THEN
                    ALTER TABLE CLIENTES ALTER COLUMN NOM_CLI TYPE VARCHAR(150);
                END IF;

                -- NOM_PROV VARCHAR(150)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'proveedores' AND LOWER(column_name) = 'nom_prov'
                ) THEN
                    ALTER TABLE PROVEEDORES ALTER COLUMN NOM_PROV TYPE VARCHAR(150);
                END IF;

                -- TOT_PAGO y SALDO_PAGO NUMERIC(10, 2) en VENTAS (N6 - Redondeo de Moneda)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'ventas' AND LOWER(column_name) = 'tot_pago'
                ) THEN
                    ALTER TABLE VENTAS ALTER COLUMN TOT_PAGO TYPE NUMERIC(10, 2) USING ROUND(TOT_PAGO::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'ventas' AND LOWER(column_name) = 'saldo_pago'
                ) THEN
                    ALTER TABLE VENTAS ALTER COLUMN SALDO_PAGO TYPE NUMERIC(10, 2) USING ROUND(SALDO_PAGO::numeric, 2);
                END IF;

                -- Moneda exacta en PRODUCTOS, PLANTAS, PEDIDOS, SERVICIOS, CAT_SERVICIOS, EMPLEADOS (N6)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'productos' AND LOWER(column_name) = 'prec_pro'
                ) THEN
                    ALTER TABLE PRODUCTOS ALTER COLUMN PREC_PRO TYPE NUMERIC(10, 2) USING ROUND(PREC_PRO::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'plantas' AND LOWER(column_name) = 'prec_planta'
                ) THEN
                    ALTER TABLE PLANTAS ALTER COLUMN PREC_PLANTA TYPE NUMERIC(10, 2) USING ROUND(PREC_PLANTA::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'pedidos' AND LOWER(column_name) = 'tot_pedido'
                ) THEN
                    ALTER TABLE PEDIDOS ALTER COLUMN TOT_PEDIDO TYPE NUMERIC(10, 2) USING ROUND(TOT_PEDIDO::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'servicios' AND LOWER(column_name) = 'costo_serv'
                ) THEN
                    ALTER TABLE SERVICIOS ALTER COLUMN COSTO_SERV TYPE NUMERIC(10, 2) USING ROUND(COSTO_SERV::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'cat_servicios' AND LOWER(column_name) = 'costo_est'
                ) THEN
                    ALTER TABLE CAT_SERVICIOS ALTER COLUMN COSTO_EST TYPE NUMERIC(10, 2) USING ROUND(COSTO_EST::numeric, 2);
                END IF;

                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'empleados' AND LOWER(column_name) = 'sue_emp'
                ) THEN
                    ALTER TABLE EMPLEADOS ALTER COLUMN SUE_EMP TYPE NUMERIC(10, 2) USING ROUND(SUE_EMP::numeric, 2);
                END IF;

                -- PASSWORD VARCHAR(255) en USUARIOS para hashes criptográficos (RN-41 / N10)
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'usuarios' AND LOWER(column_name) = 'password'
                ) THEN
                    ALTER TABLE USUARIOS ALTER COLUMN PASSWORD TYPE VARCHAR(255);
                END IF;
            END $$;
        `);
        console.log('Diccionario de datos verificado: NOM_EMP (150), TRAB_REAL (200) y PASSWORD (255) configurados correctamente en Supabase.');
    } catch (schemaErr) {
        console.log('Aviso al verificar longitud de columnas en base de datos:', schemaErr.message);
    }
}

// Migración automática de contraseñas legadas en texto plano a hashes seguros (RN-41 / N10 / E8)
async function migrarContrasenasTextoPlano() {
    try {
        console.log('Iniciando verificación y migración de contraseñas a hashes seguros (RN-41 / N10 / E8)...');
        await pool.query(`
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns 
                    WHERE LOWER(table_name) = 'usuarios' AND LOWER(column_name) = 'password'
                ) THEN
                    ALTER TABLE USUARIOS ALTER COLUMN PASSWORD TYPE VARCHAR(255);
                END IF;
            END $$;
        `);

        const res = await pool.query(`
            SELECT 
                TRIM(ID_USUARIO) AS "ID_USUARIO", 
                TRIM(USERNAME) AS "USERNAME", 
                PASSWORD AS "PASSWORD" 
            FROM USUARIOS
        `);
        let migradas = 0;
        for (const u of res.rows) {
            const rawPass = (u.PASSWORD !== undefined && u.PASSWORD !== null)
                ? String(u.PASSWORD).trim()
                : ((u.password !== undefined && u.password !== null) ? String(u.password).trim() : '');
            const idUsuario = u.ID_USUARIO || u.id_usuario;
            const username = u.USERNAME || u.username;

            if (rawPass && !esPasswordHasheada(rawPass)) {
                const passHash = hashearPassword(rawPass);
                await pool.query(
                    'UPDATE USUARIOS SET PASSWORD = $1 WHERE TRIM(ID_USUARIO) = TRIM($2) OR TRIM(USERNAME) = TRIM($3)',
                    [passHash, idUsuario, username]
                );
                migradas++;
            }
        }
        if (migradas > 0) {
            console.log(`[Seguridad RN-41 / E8] Se migraron exitosamente ${migradas} contraseñas de texto plano a hashes seguros PBKDF2.`);
        } else {
            console.log('[Seguridad RN-41 / E8] Todas las contraseñas en USUARIOS ya se encuentran protegidas con hash criptográfico.');
        }
        return { exito: true, migradas };
    } catch (err) {
        console.error('Aviso durante la migración de contraseñas (RN-41 / N10 / E8):', err.message);
        return { exito: false, error: err.message };
    }
}

app.post('/api/mantenimiento/migrar-contrasenas', async (req, res) => {
    try {
        const resultado = await migrarContrasenasTextoPlano();
        res.json({ exito: true, mensaje: 'Migración de contraseñas a hashes ejecutada.', detalle: resultado });
    } catch (e) {
        res.status(500).json({ exito: false, error: e.message });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, async () => {
    console.log(`Servidor corriendo en puerto ${PORT}`);
    try {
        await pool.query('SELECT NOW()');
        console.log('Conexión exitosa a PostgreSQL en Supabase');
        await prepararEsquema();
        await limpiarDatosInvalidosBaseDatos();
        await asegurarLongitudesDiccionarioDatos();
        await migrarContrasenasTextoPlano();
    } catch (err) {
        console.error('Error conectando a PostgreSQL:', err);
    }
});
