// Utilidades compartidas: sesión, escape de texto y campos numéricos.
(function () {
    // 1. Cada llamada a la API lleva el token de sesión (RN-07). Si el servidor la rechaza, se vuelve al login.
    const fetchOriginal = window.fetch.bind(window);
    window.fetch = function (url, opciones) {
        const ruta = String(url);
        if (!ruta.startsWith('/api/') || ruta === '/api/login') return fetchOriginal(url, opciones);
        const cabeceras = Object.assign({}, opciones && opciones.headers, {
            Authorization: 'Bearer ' + (localStorage.getItem('tokenSesion') || '')
        });
        return fetchOriginal(url, Object.assign({}, opciones, { headers: cabeceras })).then(function (res) {
            if (res.status === 401) {
                localStorage.clear();
                window.location.replace('/');
                return new Promise(function () {});
            }
            return res;
        });
    };

    // E79: el rol y el usuario de la interfaz salen de la sesión verificada por el servidor.
    // Se consulta antes de dibujar la página y sobrescribe cualquier valor alterado en el navegador.
    if (window.location.pathname !== '/' && !window.location.pathname.endsWith('login.html')) {
        let sesion = null;
        let estadoHttp = 0;
        try {
            const x = new XMLHttpRequest();
            x.open('GET', '/api/sesion', false);
            x.setRequestHeader('Authorization', 'Bearer ' + (localStorage.getItem('tokenSesion') || ''));
            x.send();
            estadoHttp = x.status;
            if (x.status === 200) sesion = JSON.parse(x.responseText);
        } catch (e) { /* sin conexión: se conservan las protecciones del servidor */ }
        if (sesion) {
            localStorage.setItem('usuarioLogueado', sesion.usuario);
            localStorage.setItem('rolUsuario', sesion.rol);
        } else if (estadoHttp === 401) {
            localStorage.clear();
            window.location.replace('/');
        } else {
            localStorage.setItem('rolUsuario', '');
        }
    }

    // E72: listas con aviso visible cuando la carga falla
    window.cargarLista = function (url) {
        return window.fetch(url).then(function (res) {
            if (!res.ok) throw new Error('HTTP ' + res.status);
            return res.json();
        }).then(function (datos) {
            if (!Array.isArray(datos)) throw new Error('Respuesta inesperada');
            return datos;
        });
    };
    window.falloCarga = function (id) {
        const el = document.getElementById(id);
        if (!el) return;
        const mensaje = 'No se pudieron cargar los datos. Recargue la página.';
        if (el.tagName === 'SELECT') el.innerHTML = '<option value="">' + mensaje + '</option>';
        else el.innerHTML = '<p style="color:#b00020;padding:10px;">' + mensaje + '</p>';
    };

    // 2. El texto se guarda literal en la base de datos y se escapa solo al mostrarlo (RN-19 / V-07)
    window.esc = function (valor) {
        if (valor === null || valor === undefined) return '';
        return String(valor)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    };
    // Para valores dentro de una cadena de JavaScript en un atributo onclick="f('...')"
    window.escJs = function (valor) {
        return window.esc(String(valor ?? '').replace(/\\/g, '\\\\').replace(/'/g, "\\'"));
    };

    // 3. Campos numéricos: <input type="text" data-numero="decimal|entero">
    const PARCIAL = { decimal: /^\d*(\.\d*)?$/, entero: /^\d*$/, telefono: /^[\d\s-]*$/ };
    const COMPLETO = { decimal: /^(\d+(\.\d+)?|\.\d+|\d+\.)$/, entero: /^\d+$/, telefono: /^([\s-]*\d){10}[\s-]*$/ };

    function textoError(campo) {
        if (campo.dataset.numero === 'telefono') return 'El teléfono debe tener 10 dígitos numéricos, sin letras (ejemplo: 5512345678).';
        return campo.dataset.numero === 'entero'
            ? 'Este campo solo acepta números enteros mayores o iguales a 0.'
            : 'Este campo solo acepta valores numéricos mayores o iguales a 0.';
    }

    function marcar(campo, invalido) {
        let aviso = campo.nextElementSibling;
        if (!aviso || !aviso.classList.contains('aviso-numero')) {
            if (!invalido) {
                delete campo.dataset.invalido;
                return;
            }
            aviso = document.createElement('small');
            aviso.className = 'aviso-numero';
            aviso.style.cssText = 'display:block;color:#b00020;margin-top:4px;';
            campo.insertAdjacentElement('afterend', aviso);
        }
        aviso.textContent = invalido ? textoError(campo) : '';
        if (invalido) campo.dataset.invalido = '1';
        else delete campo.dataset.invalido;
    }

    // Bloquea letras y símbolos al teclear o pegar, y avisa
    document.addEventListener('beforeinput', function (e) {
        const campo = e.target;
        if (!campo.dataset || !campo.dataset.numero || e.data === null) return;
        const propuesto = campo.value.slice(0, campo.selectionStart) + e.data + campo.value.slice(campo.selectionEnd);
        if (!PARCIAL[campo.dataset.numero].test(propuesto)) {
            e.preventDefault();
            marcar(campo, true);
        }
    }, true);

    document.addEventListener('input', function (e) {
        const campo = e.target;
        if (campo.dataset && campo.dataset.numero) {
            marcar(campo, campo.value !== '' && !PARCIAL[campo.dataset.numero].test(campo.value));
        }
    }, true);

    // Si se intentó capturar texto, no se envía el formulario: no se guarda ni se genera ID
    document.addEventListener('submit', function (e) {
        const campos = Array.from(e.target.querySelectorAll('input[data-numero]'));
        const malo = campos.find(function (c) {
            if (c.disabled || c.offsetParent === null) return false;
            const v = c.value.trim();
            return c.dataset.invalido === '1' || (v !== '' && !COMPLETO[c.dataset.numero].test(v));
        });
        if (!malo) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        marcar(malo, true);
        const etiqueta = malo.parentElement.querySelector('label');
        const mensaje = (etiqueta ? etiqueta.textContent.replace(/:\s*$/, '') + ': ' : '') + textoError(malo)
            + ' Corrija el valor; no se guardó el registro.';
        if (typeof window.mostrarAviso === 'function') window.mostrarAviso('Valor no numérico', mensaje);
        else if (typeof window.mostrarMensaje === 'function') window.mostrarMensaje('Valor no numérico', mensaje);
        else if (document.getElementById('modalMensaje')) {
            window.esExito = false;
            document.getElementById('tituloModal').innerText = 'Valor no numérico';
            document.getElementById('textoModal').innerText = mensaje;
            document.getElementById('modalMensaje').style.display = 'flex';
        }
    }, true);
})();
