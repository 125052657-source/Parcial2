import hmac
import re
import secrets
from datetime import date, datetime, time, timedelta
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, send_file, session, url_for
from flask_mysqldb import MySQL
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "clave_secreta_sistema_medico_2026"

# Configuración de seguridad de cookies y sesión
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# Configuración de conexión a MySQL
app.config["MYSQL_HOST"] = "localhost"
app.config["MYSQL_USER"] = "root"
app.config["MYSQL_PASSWORD"] = ""
app.config["MYSQL_DB"] = "sistema_medico"
app.config["MYSQL_CURSORCLASS"] = "DictCursor"

mysql = MySQL(app)

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
NOMBRE_REGEX = re.compile(r"^[A-Za-zÁÉÍÓÚáéíóúÑñÜü.\-'\s]{3,100}$")
PHONE_REGEX = re.compile(r"^[0-9+\-\s()]{7,20}$")
HORA_RANGO_REGEX = re.compile(
    r"(\d{1,2}:\d{2})\s*(am|pm|a\.m\.|p\.m\.)?\s*[-–aA]\s*(\d{1,2}:\d{2})\s*(am|pm|a\.m\.|p\.m\.)?",
    re.IGNORECASE,
)

ESTADOS_CITA = ("Pendiente", "Confirmada", "Atendida", "Cancelada")
TABS_ADMIN = ("usuarios", "citas", "catalogos")
HORA_CLINICA_MIN = time(7, 0)
HORA_CLINICA_MAX = time(21, 0)
DIAS_MAX_ANTICIPACION = 365


# ---------- Protección CSRF ----------
def obtener_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inyectar_utilidades_globales():
    return {"csrf_token": obtener_csrf_token}


@app.before_request
def validar_csrf_en_post():
    if request.method == "POST":
        token_sesion = session.get("csrf_token", "")
        token_form = request.form.get("csrf_token", "")
        if not token_sesion or not token_form or not hmac.compare_digest(token_sesion, token_form):
            flash("Tu sesión de formulario expiró o la solicitud no es válida. Intenta nuevamente.", "error")
            destino = request.referrer or url_for("index")
            return redirect(destino)


# ---------- Decoradores de Sesión y Roles ----------
def verificar_sesion_activa():
    usuario_id = session.get("usuario_id")
    if not usuario_id:
        return False
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT u.id_usuario, u.nombre, u.correo, u.telefono, u.id_rol, r.nombre_rol
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.id_usuario = %s
            """,
            (usuario_id,),
        )
        user = cur.fetchone()
        cur.close()
    except Exception:
        return True

    if not user:
        session.clear()
        return False

    session["usuario_nombre"] = user["nombre"]
    session["usuario_correo"] = user["correo"]
    session["usuario_telefono"] = user["telefono"]
    session["rol_id"] = user["id_rol"]
    session["rol_nombre"] = user["nombre_rol"]
    return True


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "usuario_id" not in session or not verificar_sesion_activa():
            flash("Debes iniciar sesión para continuar.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def role_required(*roles_permitidos):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "usuario_id" not in session or not verificar_sesion_activa():
                flash("Debes iniciar sesión para continuar.", "warning")
                return redirect(url_for("login"))
            if session.get("rol_nombre") not in roles_permitidos:
                flash("No tienes permisos para acceder a esa sección.", "error")
                return redirect(url_for("index"))
            return f(*args, **kwargs)
        return decorated
    return decorator


# ---------- Helpers de Validación ----------
def limpiar_espacios(texto):
    return re.sub(r"\s+", " ", (texto or "").strip())


def validar_nombre(nombre):
    nombre_limpio = limpiar_espacios(nombre)
    if len(nombre_limpio) < 3 or len(nombre_limpio) > 100:
        return nombre_limpio, "El nombre debe tener entre 3 y 100 caracteres."
    if not NOMBRE_REGEX.match(nombre_limpio) or sum(c.isalpha() for c in nombre_limpio) < 3:
        return nombre_limpio, "El nombre solo puede contener letras, espacios, puntos, guiones o apóstrofes (mínimo 3 letras)."
    return nombre_limpio, None


def validar_correo(correo):
    correo_limpio = (correo or "").strip().lower()
    if len(correo_limpio) > 120 or ".." in correo_limpio or not EMAIL_REGEX.match(correo_limpio):
        return correo_limpio, "Ingresa un correo electrónico válido (máximo 120 caracteres)."
    return correo_limpio, None


def validar_telefono(telefono):
    tel_limpio = limpiar_espacios(telefono)
    digitos = re.sub(r"\D", "", tel_limpio)
    if not PHONE_REGEX.match(tel_limpio) or len(digitos) < 7 or len(digitos) > 15:
        return tel_limpio, "El teléfono debe contener entre 7 y 15 dígitos válidos."
    return tel_limpio, None


def validar_password(password, confirmar, etiqueta="La contraseña"):
    errores = []
    if len(password) < 6 or len(password) > 128:
        errores.append(f"{etiqueta} debe tener entre 6 y 128 caracteres.")
    elif any(c.isspace() for c in password):
        errores.append(f"{etiqueta} no puede contener espacios en blanco.")
    elif not re.search(r"[A-Za-zÁÉÍÓÚáéíóúÑñ]", password) or not re.search(r"\d", password):
        errores.append(f"{etiqueta} debe incluir al menos una letra y un número.")
    if password != confirmar:
        errores.append("Las contraseñas no coinciden.")
    return errores


def validar_texto_libre(texto, nombre_campo, minimo, maximo, opcional=False):
    valor = (texto or "").strip()
    if not valor:
        if opcional:
            return "", None
        return "", f"{nombre_campo} es obligatorio."
    if len(valor) < minimo or len(valor) > maximo:
        return valor, f"{nombre_campo} debe tener entre {minimo} y {maximo} caracteres."
    if sum(c.isalnum() for c in valor) < min(2, minimo):
        return valor, f"{nombre_campo} debe contener texto válido."
    return valor, None


def _parsear_hora_meridiano(hora_txt, meridiano):
    h, m = map(int, hora_txt.split(":"))
    if meridiano:
        mer = meridiano.lower().replace(".", "")
        if mer == "pm" and h < 12:
            h += 12
        elif mer == "am" and h == 12:
            h = 0
    if not (0 <= h <= 23 and 0 <= m <= 59):
        return None
    return time(h, m)


def validar_horario_doctor(fecha_obj, hora_obj, horario_str):
    if not fecha_obj or not hora_obj:
        return None

    texto = (horario_str or "").strip()
    texto_lower = texto.lower()

    if "lunes a viernes" in texto_lower and "sábado" not in texto_lower and "sabado" not in texto_lower and "domingo" not in texto_lower:
        if fecha_obj.weekday() >= 5:
            return "Este médico atiende únicamente de lunes a viernes. Selecciona una fecha hábil."
    elif ("lunes a sábado" in texto_lower or "lunes a sabado" in texto_lower) and "domingo" not in texto_lower:
        if fecha_obj.weekday() == 6:
            return "Este médico atiende de lunes a sábado. No hay consultas los domingos."

    match = HORA_RANGO_REGEX.search(texto)
    if match:
        inicio = _parsear_hora_meridiano(match.group(1), match.group(2))
        fin = _parsear_hora_meridiano(match.group(3), match.group(4))
        if inicio and fin and inicio < fin:
            if not (inicio <= hora_obj <= fin):
                return (
                    f"La hora seleccionada está fuera del horario de atención del médico "
                    f"({inicio.strftime('%H:%M')} - {fin.strftime('%H:%M')})."
                )
            return None

    if not (HORA_CLINICA_MIN <= hora_obj <= HORA_CLINICA_MAX):
        return (
            f"La hora de la cita debe estar dentro del horario general de atención "
            f"({HORA_CLINICA_MIN.strftime('%H:%M')} a {HORA_CLINICA_MAX.strftime('%H:%M')})."
        )
    return None


def validar_usuario_form(form, es_registro=True):
    nombre, err_nombre = validar_nombre(form.get("nombre", ""))
    correo, err_correo = validar_correo(form.get("correo", ""))
    telefono, err_telefono = validar_telefono(form.get("telefono", ""))
    id_rol_raw = form.get("id_rol", "").strip()
    consultorio = limpiar_espacios(form.get("consultorio", ""))
    horario = limpiar_espacios(form.get("horario", ""))
    password = form.get("password", "")
    confirmar = form.get("confirmar", "")

    errores = []
    if err_nombre:
        errores.append(err_nombre)
    if err_correo:
        errores.append(err_correo)
    if err_telefono:
        errores.append(err_telefono)

    if es_registro:
        errores.extend(validar_password(password, confirmar))

    try:
        id_rol = int(id_rol_raw)
        if id_rol <= 0:
            raise ValueError
    except ValueError:
        id_rol = None
        errores.append("Selecciona un rol válido.")

    if len(consultorio) > 50:
        errores.append("El consultorio no debe superar los 50 caracteres.")
    if len(horario) > 100:
        errores.append("El horario no debe superar los 100 caracteres.")

    datos = {
        "nombre": nombre,
        "correo": correo,
        "telefono": telefono,
        "id_rol": id_rol,
        "consultorio": consultorio or None,
        "horario": horario or None,
        "password": password,
    }
    return datos, errores


def validar_cita_form(form):
    id_doctor_raw = form.get("id_doctor", "").strip()
    fecha_raw = form.get("fecha", "").strip()
    hora_raw = form.get("hora", "").strip()
    motivo_raw = form.get("motivo", "")
    sintomas_raw = form.get("sintomas", "")

    errores = []
    try:
        id_doctor = int(id_doctor_raw)
        if id_doctor <= 0:
            raise ValueError
    except ValueError:
        id_doctor = None
        errores.append("Selecciona un médico general válido.")

    fecha_obj = None
    hoy = date.today()
    max_fecha = hoy + timedelta(days=DIAS_MAX_ANTICIPACION)
    try:
        fecha_obj = datetime.strptime(fecha_raw, "%Y-%m-%d").date()
        if fecha_obj < hoy:
            errores.append("La fecha de la cita no puede ser anterior a hoy.")
        elif fecha_obj > max_fecha:
            errores.append(f"La fecha de la cita no puede superar {DIAS_MAX_ANTICIPACION} días desde hoy.")
    except ValueError:
        errores.append("Ingresa una fecha válida (AAAA-MM-DD).")

    hora_obj = None
    try:
        hora_obj = datetime.strptime(hora_raw, "%H:%M").time()
        hora_raw = hora_obj.strftime("%H:%M")
    except ValueError:
        errores.append("Ingresa una hora válida (HH:MM).")

    if fecha_obj and hora_obj:
        if datetime.combine(fecha_obj, hora_obj) <= datetime.now():
            errores.append("La fecha y hora de la cita deben ser posteriores al momento actual.")

    motivo, err_motivo = validar_texto_libre(limpiar_espacios(motivo_raw), "El motivo de consulta", 3, 150)
    if err_motivo:
        errores.append(err_motivo)

    sintomas, err_sintomas = validar_texto_libre(sintomas_raw, "Los síntomas", 1, 500, opcional=True)
    if err_sintomas:
        errores.append(err_sintomas)

    datos = {
        "id_doctor": id_doctor,
        "fecha": fecha_raw,
        "hora": hora_raw,
        "hora_str": hora_raw,
        "fecha_obj": fecha_obj,
        "hora_obj": hora_obj,
        "motivo": motivo,
        "sintomas": sintomas,
    }
    return datos, errores


# ---------- Rutas de Acceso ----------
@app.route("/logo")
def logo():
    return send_file("logo.jpg", mimetype="image/jpeg")


@app.route("/fondo")
def fondo():
    return send_file("fondo.jpg", mimetype="image/jpeg")


@app.route("/")
def index():
    if "usuario_id" in session and verificar_sesion_activa():
        rol = session.get("rol_nombre")
        if rol == "Administrador":
            return redirect(url_for("admin"))
        if rol == "Doctor":
            return redirect(url_for("doctor"))
        return redirect(url_for("usuario"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "usuario_id" in session and verificar_sesion_activa():
        return redirect(url_for("index"))

    if request.method == "POST":
        correo, err_correo = validar_correo(request.form.get("correo", ""))
        password = request.form.get("password", "")

        if err_correo or not password or len(password) > 128:
            flash("Ingresa un correo electrónico válido y tu contraseña.", "error")
            return render_template("login.html", correo=correo)

        try:
            cur = mysql.connection.cursor()
            cur.execute(
                """
                SELECT u.id_usuario, u.nombre, u.correo, u.telefono, u.password, u.id_rol,
                       u.consultorio, u.horario, r.nombre_rol
                FROM usuarios u
                INNER JOIN roles r ON u.id_rol = r.id_rol
                WHERE LOWER(u.correo) = %s
                """,
                (correo,),
            )
            user = cur.fetchone()
            cur.close()
        except Exception as e:
            flash(f"Error de conexión con la base de datos: {e}", "error")
            return render_template("login.html", correo=correo)

        if user and check_password_hash(user["password"], password):
            session.clear()
            session.permanent = True
            session["usuario_id"] = user["id_usuario"]
            session["usuario_nombre"] = user["nombre"]
            session["usuario_correo"] = user["correo"]
            session["usuario_telefono"] = user["telefono"]
            session["rol_id"] = user["id_rol"]
            session["rol_nombre"] = user["nombre_rol"]
            obtener_csrf_token()

            flash(f"Bienvenido, {user['nombre']}.", "success")
            return redirect(url_for("index"))

        flash("Correo o contraseña incorrectos.", "error")
        return render_template("login.html", correo=correo)

    return render_template("login.html")


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if "usuario_id" in session and verificar_sesion_activa():
        return redirect(url_for("index"))

    roles = []
    consultorios = []
    horarios = []
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_rol, nombre_rol FROM roles ORDER BY id_rol ASC")
        roles = cur.fetchall()
        cur.execute("SELECT id_consultorio, nombre_consultorio FROM consultorios ORDER BY id_consultorio ASC")
        consultorios = cur.fetchall()
        cur.execute("SELECT id_horario, descripcion_horario FROM horarios ORDER BY id_horario ASC")
        horarios = cur.fetchall()
        cur.close()
    except Exception as e:
        flash(f"Error al cargar los catálogos: {e}", "error")

    if request.method == "POST":
        datos, errores = validar_usuario_form(request.form, es_registro=True)

        if errores:
            for err in errores:
                flash(err, "error")
            return render_template(
                "registro.html",
                roles=roles,
                consultorios=consultorios,
                horarios=horarios,
                form=datos,
            )

        try:
            cur = mysql.connection.cursor()
            cur.execute("SELECT id_rol, nombre_rol FROM roles WHERE id_rol = %s", (datos["id_rol"],))
            rol_obj = cur.fetchone()
            if not rol_obj:
                cur.close()
                flash("El rol seleccionado no existe.", "error")
                return render_template(
                    "registro.html",
                    roles=roles,
                    consultorios=consultorios,
                    horarios=horarios,
                    form=datos,
                )

            if rol_obj["nombre_rol"] == "Doctor":
                cur.execute(
                    "SELECT id_consultorio FROM consultorios WHERE nombre_consultorio = %s",
                    (datos["consultorio"],),
                )
                cons_ok = cur.fetchone()
                cur.execute(
                    "SELECT id_horario FROM horarios WHERE descripcion_horario = %s",
                    (datos["horario"],),
                )
                hor_ok = cur.fetchone()
                if not cons_ok or not hor_ok:
                    cur.close()
                    flash("Selecciona un consultorio y horario válidos para el médico.", "error")
                    return render_template(
                        "registro.html",
                        roles=roles,
                        consultorios=consultorios,
                        horarios=horarios,
                        form=datos,
                    )
            else:
                datos["consultorio"] = None
                datos["horario"] = None

            cur.execute("SELECT id_usuario FROM usuarios WHERE LOWER(correo) = %s", (datos["correo"],))
            if cur.fetchone():
                cur.close()
                flash("Ya existe una cuenta registrada con ese correo.", "error")
                return render_template(
                    "registro.html",
                    roles=roles,
                    consultorios=consultorios,
                    horarios=horarios,
                    form=datos,
                )

            password_hash = generate_password_hash(datos["password"])
            cur.execute(
                """
                INSERT INTO usuarios (nombre, correo, telefono, password, id_rol, consultorio, horario)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    datos["nombre"],
                    datos["correo"],
                    datos["telefono"],
                    password_hash,
                    datos["id_rol"],
                    datos["consultorio"],
                    datos["horario"],
                ),
            )
            mysql.connection.commit()
            cur.close()

            flash("Cuenta registrada correctamente. Ya puedes iniciar sesión.", "success")
            return redirect(url_for("login"))
        except Exception as e:
            flash(f"Error al registrar el usuario: {e}", "error")
            return render_template(
                "registro.html",
                roles=roles,
                consultorios=consultorios,
                horarios=horarios,
                form=datos,
            )

    return render_template(
        "registro.html",
        roles=roles,
        consultorios=consultorios,
        horarios=horarios,
        form={},
    )


@app.route("/logout")
def logout():
    session.clear()
    flash("Has cerrado sesión correctamente.", "info")
    return redirect(url_for("login"))


@app.route("/perfil", methods=["POST"])
@login_required
def actualizar_mi_perfil():
    nombre, err_nombre = validar_nombre(request.form.get("nombre", ""))
    telefono, err_telefono = validar_telefono(request.form.get("telefono", ""))
    password = request.form.get("password", "")
    confirmar = request.form.get("confirmar", "")

    errores = []
    if err_nombre:
        errores.append(err_nombre)
    if err_telefono:
        errores.append(err_telefono)
    if password or confirmar:
        errores.extend(validar_password(password, confirmar, etiqueta="La nueva contraseña"))

    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("index"))

    try:
        cur = mysql.connection.cursor()
        if password:
            cur.execute("SELECT password FROM usuarios WHERE id_usuario = %s", (session["usuario_id"],))
            actual = cur.fetchone()
            if actual and check_password_hash(actual["password"], password):
                cur.close()
                flash("La nueva contraseña debe ser diferente a tu contraseña actual.", "warning")
                return redirect(url_for("index"))

            password_hash = generate_password_hash(password)
            cur.execute(
                "UPDATE usuarios SET nombre = %s, telefono = %s, password = %s WHERE id_usuario = %s",
                (nombre, telefono, password_hash, session["usuario_id"]),
            )
        else:
            cur.execute(
                "UPDATE usuarios SET nombre = %s, telefono = %s WHERE id_usuario = %s",
                (nombre, telefono, session["usuario_id"]),
            )
        mysql.connection.commit()
        cur.close()

        session["usuario_nombre"] = nombre
        session["usuario_telefono"] = telefono
        flash("Tu perfil se actualizó correctamente.", "success")
    except Exception as e:
        flash(f"Error al actualizar tu perfil: {e}", "error")

    return redirect(url_for("index"))


# ---------- Panel de Administrador ----------
@app.route("/admin")
@role_required("Administrador")
def admin():
    q = limpiar_espacios(request.args.get("q", ""))[:100]
    rol_filtro = request.args.get("rol", "").strip()
    tab = request.args.get("tab", "usuarios").strip()
    if tab not in TABS_ADMIN:
        tab = "usuarios"

    usuarios_lista = []
    roles = []
    consultorios = []
    horarios = []
    citas_lista = []
    resumen = {"usuarios": 0, "doctores": 0, "pacientes": 0, "citas": 0}

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_rol, nombre_rol FROM roles ORDER BY id_rol ASC")
        roles = cur.fetchall()
        roles_validos = {r["nombre_rol"] for r in roles}
        if rol_filtro and rol_filtro not in roles_validos:
            rol_filtro = ""

        query = """
            SELECT u.id_usuario, u.nombre, u.correo, u.telefono, u.id_rol,
                   u.consultorio, u.horario, u.fecha_registro, r.nombre_rol
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE 1=1
        """
        params = []
        if q:
            like_q = f"%{q}%"
            query += " AND (u.nombre LIKE %s OR u.correo LIKE %s OR u.telefono LIKE %s)"
            params.extend([like_q, like_q, like_q])
        if rol_filtro:
            query += " AND r.nombre_rol = %s"
            params.append(rol_filtro)
        query += " ORDER BY u.id_usuario DESC"

        cur.execute(query, tuple(params))
        usuarios_lista = cur.fetchall()

        cur.execute("SELECT id_consultorio, nombre_consultorio FROM consultorios ORDER BY id_consultorio ASC")
        consultorios = cur.fetchall()
        cur.execute("SELECT id_horario, descripcion_horario FROM horarios ORDER BY id_horario ASC")
        horarios = cur.fetchall()

        cur.execute(
            """
            SELECT r.nombre_rol, COUNT(*) AS total
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            GROUP BY r.nombre_rol
            """
        )
        for row in cur.fetchall():
            resumen["usuarios"] += row["total"]
            if row["nombre_rol"] == "Doctor":
                resumen["doctores"] = row["total"]
            elif row["nombre_rol"] == "Usuario":
                resumen["pacientes"] = row["total"]

        cur.execute(
            """
            SELECT c.*, p.nombre AS paciente_nombre, d.nombre AS doctor_nombre, d.consultorio AS doctor_consultorio
            FROM citas c
            INNER JOIN usuarios p ON c.id_paciente = p.id_usuario
            INNER JOIN usuarios d ON c.id_doctor = d.id_usuario
            ORDER BY c.fecha DESC, c.hora DESC
            """
        )
        citas_lista = cur.fetchall()
        resumen["citas"] = len(citas_lista)
        cur.close()
    except Exception as e:
        flash(f"Error al consultar usuarios: {e}", "error")

    return render_template(
        "administrador.html",
        usuarios=usuarios_lista,
        roles=roles,
        consultorios=consultorios,
        horarios=horarios,
        citas=citas_lista,
        estados=ESTADOS_CITA,
        resumen=resumen,
        q=q,
        rol_filtro=rol_filtro,
        tab=tab,
    )


@app.route("/admin/usuarios/crear", methods=["POST"])
@role_required("Administrador")
def admin_crear_usuario():
    datos, errores = validar_usuario_form(request.form, es_registro=True)
    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("admin", tab="usuarios"))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_rol, nombre_rol FROM roles WHERE id_rol = %s", (datos["id_rol"],))
        rol_obj = cur.fetchone()
        if not rol_obj:
            cur.close()
            flash("El rol seleccionado no existe.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        if rol_obj["nombre_rol"] == "Doctor":
            cur.execute(
                "SELECT id_consultorio FROM consultorios WHERE nombre_consultorio = %s",
                (datos["consultorio"],),
            )
            cons_ok = cur.fetchone()
            cur.execute(
                "SELECT id_horario FROM horarios WHERE descripcion_horario = %s",
                (datos["horario"],),
            )
            hor_ok = cur.fetchone()
            if not cons_ok or not hor_ok:
                cur.close()
                flash("Selecciona un consultorio y horario válidos para el doctor.", "error")
                return redirect(url_for("admin", tab="usuarios"))
        else:
            datos["consultorio"] = None
            datos["horario"] = None

        cur.execute("SELECT id_usuario FROM usuarios WHERE LOWER(correo) = %s", (datos["correo"],))
        if cur.fetchone():
            cur.close()
            flash("Ya existe un usuario con ese correo electrónico.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        password_hash = generate_password_hash(datos["password"])
        cur.execute(
            """
            INSERT INTO usuarios (nombre, correo, telefono, password, id_rol, consultorio, horario)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                datos["nombre"],
                datos["correo"],
                datos["telefono"],
                password_hash,
                datos["id_rol"],
                datos["consultorio"],
                datos["horario"],
            ),
        )
        mysql.connection.commit()
        cur.close()
        flash("Usuario registrado exitosamente.", "success")
    except Exception as e:
        flash(f"No se pudo registrar el usuario: {e}", "error")

    return redirect(url_for("admin", tab="usuarios"))


@app.route("/admin/usuarios/editar/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_editar_usuario(id):
    datos, errores = validar_usuario_form(request.form, es_registro=False)
    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("admin", tab="usuarios"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT u.id_usuario, r.nombre_rol AS rol_actual
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.id_usuario = %s
            """,
            (id,),
        )
        usuario_actual = cur.fetchone()
        if not usuario_actual:
            cur.close()
            flash("El usuario no existe.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        cur.execute("SELECT id_rol, nombre_rol FROM roles WHERE id_rol = %s", (datos["id_rol"],))
        rol_obj = cur.fetchone()
        if not rol_obj:
            cur.close()
            flash("El rol seleccionado no existe.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        if id == session.get("usuario_id") and rol_obj["nombre_rol"] != "Administrador":
            cur.close()
            flash("No puedes quitarte el rol de Administrador mientras tienes la sesión activa.", "warning")
            return redirect(url_for("admin", tab="usuarios"))

        if usuario_actual["rol_actual"] == "Doctor" and rol_obj["nombre_rol"] != "Doctor":
            cur.execute(
                """
                SELECT COUNT(*) AS total FROM citas
                WHERE id_doctor = %s AND estado IN ('Pendiente', 'Confirmada')
                """,
                (id,),
            )
            citas_activas = cur.fetchone()["total"]
            if citas_activas > 0:
                cur.close()
                flash(
                    f"No puedes cambiar el rol de este médico porque tiene {citas_activas} cita(s) activa(s) asignada(s).",
                    "warning",
                )
                return redirect(url_for("admin", tab="usuarios"))

        if rol_obj["nombre_rol"] == "Doctor":
            cur.execute(
                "SELECT id_consultorio FROM consultorios WHERE nombre_consultorio = %s",
                (datos["consultorio"],),
            )
            cons_ok = cur.fetchone()
            cur.execute(
                "SELECT id_horario FROM horarios WHERE descripcion_horario = %s",
                (datos["horario"],),
            )
            hor_ok = cur.fetchone()
            if not cons_ok or not hor_ok:
                cur.close()
                flash("Selecciona un consultorio y horario válidos para el doctor.", "error")
                return redirect(url_for("admin", tab="usuarios"))
        else:
            datos["consultorio"] = None
            datos["horario"] = None

        cur.execute(
            "SELECT id_usuario FROM usuarios WHERE LOWER(correo) = %s AND id_usuario != %s",
            (datos["correo"], id),
        )
        if cur.fetchone():
            cur.close()
            flash("Ya existe otro usuario con ese correo electrónico.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        cur.execute(
            """
            UPDATE usuarios
            SET nombre = %s, correo = %s, telefono = %s, id_rol = %s, consultorio = %s, horario = %s
            WHERE id_usuario = %s
            """,
            (
                datos["nombre"],
                datos["correo"],
                datos["telefono"],
                datos["id_rol"],
                datos["consultorio"],
                datos["horario"],
                id,
            ),
        )
        mysql.connection.commit()
        cur.close()

        if id == session.get("usuario_id"):
            session["usuario_nombre"] = datos["nombre"]
            session["usuario_correo"] = datos["correo"]
            session["usuario_telefono"] = datos["telefono"]

        flash("Datos del usuario actualizados correctamente.", "success")
    except Exception as e:
        flash(f"Error al actualizar el usuario: {e}", "error")

    return redirect(url_for("admin", tab="usuarios"))


@app.route("/admin/usuarios/editar-password/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_editar_password(id):
    password = request.form.get("password", "")
    confirmar = request.form.get("confirmar", "")

    errores = validar_password(password, confirmar, etiqueta="La nueva contraseña")
    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("admin", tab="usuarios"))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_usuario FROM usuarios WHERE id_usuario = %s", (id,))
        if not cur.fetchone():
            cur.close()
            flash("El usuario no existe.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        password_hash = generate_password_hash(password)
        cur.execute("UPDATE usuarios SET password = %s WHERE id_usuario = %s", (password_hash, id))
        mysql.connection.commit()
        cur.close()
        flash("Contraseña actualizada correctamente.", "success")
    except Exception as e:
        flash(f"Error al actualizar contraseña: {e}", "error")

    return redirect(url_for("admin", tab="usuarios"))


@app.route("/admin/usuarios/eliminar/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_eliminar_usuario(id):
    if id == session.get("usuario_id"):
        flash("No puedes eliminar tu propia cuenta mientras tienes la sesión activa.", "warning")
        return redirect(url_for("admin", tab="usuarios"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT u.id_usuario, r.nombre_rol
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.id_usuario = %s
            """,
            (id,),
        )
        objetivo = cur.fetchone()
        if not objetivo:
            cur.close()
            flash("El usuario que intentas eliminar no existe.", "error")
            return redirect(url_for("admin", tab="usuarios"))

        if objetivo["nombre_rol"] == "Administrador":
            cur.execute(
                """
                SELECT COUNT(*) AS total
                FROM usuarios u
                INNER JOIN roles r ON u.id_rol = r.id_rol
                WHERE r.nombre_rol = 'Administrador'
                """
            )
            if cur.fetchone()["total"] <= 1:
                cur.close()
                flash("No se puede eliminar al último Administrador del sistema.", "warning")
                return redirect(url_for("admin", tab="usuarios"))

        cur.execute("DELETE FROM usuarios WHERE id_usuario = %s", (id,))
        mysql.connection.commit()
        cur.close()
        flash("Usuario eliminado correctamente.", "success")
    except Exception as e:
        flash(f"No se pudo eliminar el usuario: {e}", "error")

    return redirect(url_for("admin", tab="usuarios"))


@app.route("/admin/consultorios/crear", methods=["POST"])
@role_required("Administrador")
def admin_crear_consultorio():
    nombre, err = validar_texto_libre(
        limpiar_espacios(request.form.get("nombre_consultorio", "")),
        "El nombre del consultorio",
        3,
        50,
    )
    if err:
        flash(err, "error")
        return redirect(url_for("admin", tab="catalogos"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_consultorio FROM consultorios WHERE LOWER(nombre_consultorio) = LOWER(%s)",
            (nombre,),
        )
        if cur.fetchone():
            cur.close()
            flash("Ese consultorio ya está registrado.", "warning")
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute("INSERT INTO consultorios (nombre_consultorio) VALUES (%s)", (nombre,))
        mysql.connection.commit()
        cur.close()
        flash("Consultorio agregado correctamente.", "success")
    except Exception as e:
        flash(f"Error al agregar consultorio: {e}", "error")

    return redirect(url_for("admin", tab="catalogos"))


@app.route("/admin/consultorios/eliminar/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_eliminar_consultorio(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT nombre_consultorio FROM consultorios WHERE id_consultorio = %s", (id,))
        cons = cur.fetchone()
        if not cons:
            cur.close()
            flash("El consultorio seleccionado no existe.", "error")
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute(
            "SELECT COUNT(*) AS total FROM usuarios WHERE consultorio = %s",
            (cons["nombre_consultorio"],),
        )
        en_uso = cur.fetchone()["total"]
        if en_uso > 0:
            cur.close()
            flash(
                f"No puedes eliminar '{cons['nombre_consultorio']}' porque está asignado a {en_uso} médico(s).",
                "warning",
            )
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute("DELETE FROM consultorios WHERE id_consultorio = %s", (id,))
        mysql.connection.commit()
        cur.close()
        flash("Consultorio eliminado del catálogo.", "success")
    except Exception as e:
        flash(f"No se pudo eliminar el consultorio: {e}", "error")

    return redirect(url_for("admin", tab="catalogos"))


@app.route("/admin/horarios/crear", methods=["POST"])
@role_required("Administrador")
def admin_crear_horario():
    descripcion, err = validar_texto_libre(
        limpiar_espacios(request.form.get("descripcion_horario", "")),
        "La descripción del horario",
        5,
        100,
    )
    if err:
        flash(err, "error")
        return redirect(url_for("admin", tab="catalogos"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_horario FROM horarios WHERE LOWER(descripcion_horario) = LOWER(%s)",
            (descripcion,),
        )
        if cur.fetchone():
            cur.close()
            flash("Ese horario ya está registrado.", "warning")
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute("INSERT INTO horarios (descripcion_horario) VALUES (%s)", (descripcion,))
        mysql.connection.commit()
        cur.close()
        flash("Horario agregado correctamente.", "success")
    except Exception as e:
        flash(f"Error al agregar horario: {e}", "error")

    return redirect(url_for("admin", tab="catalogos"))


@app.route("/admin/horarios/eliminar/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_eliminar_horario(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT descripcion_horario FROM horarios WHERE id_horario = %s", (id,))
        hor = cur.fetchone()
        if not hor:
            cur.close()
            flash("El horario seleccionado no existe.", "error")
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute(
            "SELECT COUNT(*) AS total FROM usuarios WHERE horario = %s",
            (hor["descripcion_horario"],),
        )
        en_uso = cur.fetchone()["total"]
        if en_uso > 0:
            cur.close()
            flash(
                f"No puedes eliminar '{hor['descripcion_horario']}' porque está asignado a {en_uso} médico(s).",
                "warning",
            )
            return redirect(url_for("admin", tab="catalogos"))

        cur.execute("DELETE FROM horarios WHERE id_horario = %s", (id,))
        mysql.connection.commit()
        cur.close()
        flash("Horario eliminado del catálogo.", "success")
    except Exception as e:
        flash(f"No se pudo eliminar el horario: {e}", "error")

    return redirect(url_for("admin", tab="catalogos"))


@app.route("/admin/citas/estado/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_cambiar_estado_cita(id):
    nuevo_estado = request.form.get("estado", "").strip()
    if nuevo_estado not in ESTADOS_CITA:
        flash("Estado de cita inválido.", "error")
        return redirect(url_for("admin", tab="citas"))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_cita, estado, diagnostico, receta FROM citas WHERE id_cita = %s", (id,))
        cita = cur.fetchone()
        if not cita:
            cur.close()
            flash("La cita seleccionada no existe.", "error")
            return redirect(url_for("admin", tab="citas"))

        if cita["estado"] == nuevo_estado:
            cur.close()
            flash(f"La cita #{id} ya tiene el estado {nuevo_estado}.", "info")
            return redirect(url_for("admin", tab="citas"))

        if nuevo_estado == "Atendida" and (not (cita.get("diagnostico") or "").strip()):
            cur.close()
            flash(
                "No puedes marcar una cita como Atendida sin un diagnóstico registrado por el médico.",
                "warning",
            )
            return redirect(url_for("admin", tab="citas"))

        cur.execute("UPDATE citas SET estado = %s WHERE id_cita = %s", (nuevo_estado, id))
        mysql.connection.commit()
        cur.close()
        flash(f"Estado de la cita #{id} actualizado a {nuevo_estado}.", "success")
    except Exception as e:
        flash(f"Error al actualizar la cita: {e}", "error")

    return redirect(url_for("admin", tab="citas"))


@app.route("/admin/citas/eliminar/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_eliminar_cita(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM citas WHERE id_cita = %s", (id,))
        eliminadas = cur.rowcount
        mysql.connection.commit()
        cur.close()
        if eliminadas == 0:
            flash("La cita que intentas eliminar no existe.", "error")
        else:
            flash("Cita eliminada correctamente.", "success")
    except Exception as e:
        flash(f"No se pudo eliminar la cita: {e}", "error")

    return redirect(url_for("admin", tab="citas"))


# ---------- Panel de Doctor (Médico General) ----------
@app.route("/doctor")
@role_required("Doctor")
def doctor():
    q = limpiar_espacios(request.args.get("q", ""))[:100]
    estado_filtro = request.args.get("estado", "").strip()
    if estado_filtro and estado_filtro not in ESTADOS_CITA:
        estado_filtro = ""

    citas = []
    perfil_doc = {}
    consultorios = []
    horarios = []
    resumen = {"total": 0, "pendientes": 0, "confirmadas": 0, "atendidas": 0}

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_usuario, nombre, correo, telefono, consultorio, horario FROM usuarios WHERE id_usuario = %s",
            (session["usuario_id"],),
        )
        perfil_doc = cur.fetchone() or {}

        cur.execute("SELECT id_consultorio, nombre_consultorio FROM consultorios ORDER BY id_consultorio ASC")
        consultorios = cur.fetchall()
        cur.execute("SELECT id_horario, descripcion_horario FROM horarios ORDER BY id_horario ASC")
        horarios = cur.fetchall()

        query = """
            SELECT c.*, p.nombre AS paciente_nombre, p.telefono AS paciente_telefono, p.correo AS paciente_correo
            FROM citas c
            INNER JOIN usuarios p ON c.id_paciente = p.id_usuario
            WHERE c.id_doctor = %s
        """
        params = [session["usuario_id"]]
        if q:
            like_q = f"%{q}%"
            query += " AND (p.nombre LIKE %s OR c.motivo LIKE %s)"
            params.extend([like_q, like_q])
        if estado_filtro in ESTADOS_CITA:
            query += " AND c.estado = %s"
            params.append(estado_filtro)
        query += " ORDER BY c.fecha ASC, c.hora ASC"

        cur.execute(query, tuple(params))
        citas = cur.fetchall()

        cur.execute(
            "SELECT estado, COUNT(*) AS cantidad FROM citas WHERE id_doctor = %s GROUP BY estado",
            (session["usuario_id"],),
        )
        for row in cur.fetchall():
            resumen["total"] += row["cantidad"]
            if row["estado"] == "Pendiente":
                resumen["pendientes"] = row["cantidad"]
            elif row["estado"] == "Confirmada":
                resumen["confirmadas"] = row["cantidad"]
            elif row["estado"] == "Atendida":
                resumen["atendidas"] = row["cantidad"]
        cur.close()
    except Exception as e:
        flash(f"Error al cargar agenda médica: {e}", "error")

    return render_template(
        "doctor.html",
        citas=citas,
        perfil=perfil_doc,
        consultorios=consultorios,
        horarios=horarios,
        resumen=resumen,
        q=q,
        estado_filtro=estado_filtro,
        estados=ESTADOS_CITA,
    )


@app.route("/doctor/perfil", methods=["POST"])
@role_required("Doctor")
def doctor_actualizar_perfil():
    consultorio = limpiar_espacios(request.form.get("consultorio", ""))
    horario = limpiar_espacios(request.form.get("horario", ""))

    if len(consultorio) < 3 or len(consultorio) > 50:
        flash("Selecciona un consultorio válido.", "error")
        return redirect(url_for("doctor"))
    if len(horario) < 5 or len(horario) > 100:
        flash("Selecciona un horario válido.", "error")
        return redirect(url_for("doctor"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_consultorio FROM consultorios WHERE nombre_consultorio = %s",
            (consultorio,),
        )
        cons_ok = cur.fetchone()
        cur.execute(
            "SELECT id_horario FROM horarios WHERE descripcion_horario = %s",
            (horario,),
        )
        hor_ok = cur.fetchone()
        if not cons_ok or not hor_ok:
            cur.close()
            flash("Selecciona un consultorio y horario válidos del catálogo.", "error")
            return redirect(url_for("doctor"))

        cur.execute(
            "UPDATE usuarios SET consultorio = %s, horario = %s WHERE id_usuario = %s",
            (consultorio, horario, session["usuario_id"]),
        )
        mysql.connection.commit()
        cur.close()
        flash("Información de consultorio y horario actualizada.", "success")
    except Exception as e:
        flash(f"Error al actualizar perfil médico: {e}", "error")

    return redirect(url_for("doctor"))


@app.route("/doctor/cita/<int:id>/estado", methods=["POST"])
@role_required("Doctor")
def doctor_cambiar_estado_cita(id):
    nuevo_estado = request.form.get("estado", "").strip()
    if nuevo_estado not in ("Confirmada", "Cancelada"):
        flash("Estado inválido.", "error")
        return redirect(url_for("doctor"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_cita, estado FROM citas WHERE id_cita = %s AND id_doctor = %s",
            (id, session["usuario_id"]),
        )
        cita = cur.fetchone()
        if not cita:
            cur.close()
            flash("La cita no existe o no está asignada a tu agenda.", "error")
            return redirect(url_for("doctor"))

        if cita["estado"] in ("Atendida", "Cancelada"):
            cur.close()
            flash("No puedes cambiar el estado de una cita que ya fue atendida o cancelada.", "warning")
            return redirect(url_for("doctor"))

        if cita["estado"] == nuevo_estado:
            cur.close()
            flash(f"La cita ya se encuentra marcada como {nuevo_estado}.", "info")
            return redirect(url_for("doctor"))

        if nuevo_estado == "Confirmada" and cita["estado"] != "Pendiente":
            cur.close()
            flash("Solo puedes confirmar citas que estén en estado Pendiente.", "warning")
            return redirect(url_for("doctor"))

        cur.execute(
            "UPDATE citas SET estado = %s WHERE id_cita = %s AND id_doctor = %s",
            (nuevo_estado, id, session["usuario_id"]),
        )
        mysql.connection.commit()
        cur.close()
        flash(f"Cita marcada como {nuevo_estado}.", "success")
    except Exception as e:
        flash(f"Error al actualizar estado de la cita: {e}", "error")

    return redirect(url_for("doctor"))


@app.route("/doctor/cita/<int:id>/atender", methods=["POST"])
@role_required("Doctor")
def doctor_atender_cita(id):
    diagnostico, err_diag = validar_texto_libre(request.form.get("diagnostico", ""), "El diagnóstico", 5, 1000)
    receta, err_receta = validar_texto_libre(request.form.get("receta", ""), "La receta o indicaciones", 3, 1000)

    errores = [err for err in (err_diag, err_receta) if err]
    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("doctor"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id_cita, estado FROM citas WHERE id_cita = %s AND id_doctor = %s",
            (id, session["usuario_id"]),
        )
        cita = cur.fetchone()
        if not cita:
            cur.close()
            flash("La cita no existe o no está asignada a tu agenda.", "error")
            return redirect(url_for("doctor"))

        if cita["estado"] not in ("Pendiente", "Confirmada"):
            cur.close()
            flash("Solo puedes registrar consulta en citas pendientes o confirmadas.", "warning")
            return redirect(url_for("doctor"))

        cur.execute(
            """
            UPDATE citas
            SET estado = 'Atendida', diagnostico = %s, receta = %s
            WHERE id_cita = %s AND id_doctor = %s
            """,
            (diagnostico, receta, id, session["usuario_id"]),
        )
        mysql.connection.commit()
        cur.close()
        flash("Consulta registrada y cita marcada como atendida.", "success")
    except Exception as e:
        flash(f"Error al registrar consulta: {e}", "error")

    return redirect(url_for("doctor"))


# ---------- Panel de Usuario / Paciente (CRUD de Citas) ----------
@app.route("/usuario")
@role_required("Usuario")
def usuario():
    estado_filtro = request.args.get("estado", "").strip()
    if estado_filtro and estado_filtro not in ESTADOS_CITA:
        estado_filtro = ""

    citas = []
    doctores = []
    resumen = {"total": 0, "pendientes": 0, "confirmadas": 0, "atendidas": 0}

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT u.id_usuario, u.nombre, u.correo, u.telefono, u.consultorio, u.horario
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE r.nombre_rol = 'Doctor'
            ORDER BY u.nombre ASC
            """
        )
        doctores = cur.fetchall()

        query = """
            SELECT c.*, d.nombre AS doctor_nombre, d.consultorio AS doctor_consultorio, d.horario AS doctor_horario
            FROM citas c
            INNER JOIN usuarios d ON c.id_doctor = d.id_usuario
            WHERE c.id_paciente = %s
        """
        params = [session["usuario_id"]]
        if estado_filtro in ESTADOS_CITA:
            query += " AND c.estado = %s"
            params.append(estado_filtro)
        query += " ORDER BY c.fecha DESC, c.hora DESC"

        cur.execute(query, tuple(params))
        citas = cur.fetchall()

        cur.execute(
            "SELECT estado, COUNT(*) AS cantidad FROM citas WHERE id_paciente = %s GROUP BY estado",
            (session["usuario_id"],),
        )
        for row in cur.fetchall():
            resumen["total"] += row["cantidad"]
            if row["estado"] == "Pendiente":
                resumen["pendientes"] = row["cantidad"]
            elif row["estado"] == "Confirmada":
                resumen["confirmadas"] = row["cantidad"]
            elif row["estado"] == "Atendida":
                resumen["atendidas"] = row["cantidad"]
        cur.close()
    except Exception as e:
        flash(f"Error al cargar tus citas: {e}", "error")

    hoy = date.today()
    return render_template(
        "usuarios.html",
        citas=citas,
        doctores=doctores,
        resumen=resumen,
        estado_filtro=estado_filtro,
        estados=ESTADOS_CITA,
        hoy=hoy.isoformat(),
        max_fecha=(hoy + timedelta(days=DIAS_MAX_ANTICIPACION)).isoformat(),
    )


@app.route("/usuario/cita/crear", methods=["POST"])
@role_required("Usuario")
def crear_cita():
    datos, errores = validar_cita_form(request.form)
    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("usuario"))

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT u.id_usuario, u.horario
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.id_usuario = %s AND r.nombre_rol = 'Doctor'
            """,
            (datos["id_doctor"],),
        )
        doctor_obj = cur.fetchone()
        if not doctor_obj:
            cur.close()
            flash("El médico seleccionado no es válido.", "error")
            return redirect(url_for("usuario"))

        err_horario = validar_horario_doctor(datos["fecha_obj"], datos["hora_obj"], doctor_obj.get("horario"))
        if err_horario:
            cur.close()
            flash(err_horario, "warning")
            return redirect(url_for("usuario"))

        cur.execute(
            """
            SELECT id_cita FROM citas
            WHERE id_doctor = %s AND fecha = %s AND TIME_FORMAT(hora, '%%H:%%i') = %s
              AND estado IN ('Pendiente', 'Confirmada')
            """,
            (datos["id_doctor"], datos["fecha"], datos["hora"]),
        )
        if cur.fetchone():
            cur.close()
            flash("Ese médico ya tiene una cita agendada en esa fecha y hora. Elige otro horario.", "warning")
            return redirect(url_for("usuario"))

        cur.execute(
            """
            SELECT id_cita FROM citas
            WHERE id_paciente = %s AND fecha = %s AND TIME_FORMAT(hora, '%%H:%%i') = %s
              AND estado IN ('Pendiente', 'Confirmada')
            """,
            (session["usuario_id"], datos["fecha"], datos["hora"]),
        )
        if cur.fetchone():
            cur.close()
            flash("Ya tienes otra cita activa agendada en esa misma fecha y hora.", "warning")
            return redirect(url_for("usuario"))

        cur.execute(
            """
            INSERT INTO citas (id_paciente, id_doctor, fecha, hora, motivo, sintomas, estado)
            VALUES (%s, %s, %s, %s, %s, %s, 'Pendiente')
            """,
            (
                session["usuario_id"],
                datos["id_doctor"],
                datos["fecha"],
                datos["hora"],
                datos["motivo"],
                datos["sintomas"],
            ),
        )
        mysql.connection.commit()
        cur.close()
        flash("Cita médica agendada correctamente.", "success")
    except Exception as e:
        flash(f"Error al agendar cita: {e}", "error")

    return redirect(url_for("usuario"))


@app.route("/usuario/cita/editar/<int:id>", methods=["GET", "POST"])
@role_required("Usuario")
def editar_cita(id):
    hoy = date.today()
    max_fecha = (hoy + timedelta(days=DIAS_MAX_ANTICIPACION)).isoformat()

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT * FROM citas WHERE id_cita = %s AND id_paciente = %s",
            (id, session["usuario_id"]),
        )
        cita = cur.fetchone()

        cur.execute(
            """
            SELECT u.id_usuario, u.nombre, u.consultorio, u.horario
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE r.nombre_rol = 'Doctor'
            ORDER BY u.nombre ASC
            """
        )
        doctores = cur.fetchall()
        cur.close()
    except Exception as e:
        flash(f"Error al consultar la cita: {e}", "error")
        return redirect(url_for("usuario"))

    if not cita:
        flash("Cita no encontrada o no tienes permiso para editarla.", "error")
        return redirect(url_for("usuario"))

    if cita["estado"] in ("Atendida", "Cancelada"):
        flash("No puedes editar una cita que ya fue atendida o cancelada.", "warning")
        return redirect(url_for("usuario"))

    if cita.get("hora") is not None:
        cita["hora_str"] = str(cita["hora"])[:5]
        if len(cita["hora_str"]) == 4:
            cita["hora_str"] = "0" + cita["hora_str"]
    else:
        cita["hora_str"] = ""

    if request.method == "POST":
        datos, errores = validar_cita_form(request.form)
        if errores:
            for err in errores:
                flash(err, "error")
            datos["id_cita"] = id
            return render_template(
                "editar_cita.html",
                cita=datos,
                doctores=doctores,
                hoy=hoy.isoformat(),
                max_fecha=max_fecha,
            )

        try:
            cur = mysql.connection.cursor()
            cur.execute(
                """
                SELECT u.id_usuario, u.horario
                FROM usuarios u
                INNER JOIN roles r ON u.id_rol = r.id_rol
                WHERE u.id_usuario = %s AND r.nombre_rol = 'Doctor'
                """,
                (datos["id_doctor"],),
            )
            doctor_obj = cur.fetchone()
            if not doctor_obj:
                cur.close()
                flash("El médico seleccionado no es válido.", "error")
                datos["id_cita"] = id
                return render_template(
                    "editar_cita.html",
                    cita=datos,
                    doctores=doctores,
                    hoy=hoy.isoformat(),
                    max_fecha=max_fecha,
                )

            err_horario = validar_horario_doctor(datos["fecha_obj"], datos["hora_obj"], doctor_obj.get("horario"))
            if err_horario:
                cur.close()
                flash(err_horario, "warning")
                datos["id_cita"] = id
                return render_template(
                    "editar_cita.html",
                    cita=datos,
                    doctores=doctores,
                    hoy=hoy.isoformat(),
                    max_fecha=max_fecha,
                )

            cur.execute(
                """
                SELECT id_cita FROM citas
                WHERE id_doctor = %s AND fecha = %s AND TIME_FORMAT(hora, '%%H:%%i') = %s
                  AND estado IN ('Pendiente', 'Confirmada') AND id_cita != %s
                """,
                (datos["id_doctor"], datos["fecha"], datos["hora"], id),
            )
            if cur.fetchone():
                cur.close()
                flash("Ese médico ya tiene otra cita agendada en esa fecha y hora. Elige otro horario.", "warning")
                datos["id_cita"] = id
                return render_template(
                    "editar_cita.html",
                    cita=datos,
                    doctores=doctores,
                    hoy=hoy.isoformat(),
                    max_fecha=max_fecha,
                )

            cur.execute(
                """
                SELECT id_cita FROM citas
                WHERE id_paciente = %s AND fecha = %s AND TIME_FORMAT(hora, '%%H:%%i') = %s
                  AND estado IN ('Pendiente', 'Confirmada') AND id_cita != %s
                """,
                (session["usuario_id"], datos["fecha"], datos["hora"], id),
            )
            if cur.fetchone():
                cur.close()
                flash("Ya tienes otra cita activa agendada en esa misma fecha y hora.", "warning")
                datos["id_cita"] = id
                return render_template(
                    "editar_cita.html",
                    cita=datos,
                    doctores=doctores,
                    hoy=hoy.isoformat(),
                    max_fecha=max_fecha,
                )

            cambio_agenda = (
                int(cita["id_doctor"]) != int(datos["id_doctor"])
                or str(cita["fecha"]) != datos["fecha"]
                or cita["hora_str"] != datos["hora"]
            )
            nuevo_estado = "Pendiente" if (cita["estado"] == "Confirmada" and cambio_agenda) else cita["estado"]

            cur.execute(
                """
                UPDATE citas
                SET id_doctor = %s, fecha = %s, hora = %s, motivo = %s, sintomas = %s, estado = %s
                WHERE id_cita = %s AND id_paciente = %s
                """,
                (
                    datos["id_doctor"],
                    datos["fecha"],
                    datos["hora"],
                    datos["motivo"],
                    datos["sintomas"],
                    nuevo_estado,
                    id,
                    session["usuario_id"],
                ),
            )
            mysql.connection.commit()
            cur.close()
            if cita["estado"] == "Confirmada" and nuevo_estado == "Pendiente":
                flash("Cita actualizada. Como cambiaste el horario o médico, volvió a estado Pendiente de confirmación.", "info")
            else:
                flash("Cita médica actualizada correctamente.", "success")
            return redirect(url_for("usuario"))
        except Exception as e:
            flash(f"Error al actualizar la cita: {e}", "error")

    return render_template(
        "editar_cita.html",
        cita=cita,
        doctores=doctores,
        hoy=hoy.isoformat(),
        max_fecha=max_fecha,
    )


@app.route("/usuario/cita/eliminar/<int:id>", methods=["GET", "POST"])
@role_required("Usuario")
def eliminar_cita(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            """
            SELECT c.*, d.nombre AS doctor_nombre, d.consultorio AS doctor_consultorio
            FROM citas c
            INNER JOIN usuarios d ON c.id_doctor = d.id_usuario
            WHERE c.id_cita = %s AND c.id_paciente = %s
            """,
            (id, session["usuario_id"]),
        )
        cita = cur.fetchone()
        cur.close()
    except Exception as e:
        flash(f"Error al consultar la cita: {e}", "error")
        return redirect(url_for("usuario"))

    if not cita:
        flash("Cita no encontrada.", "error")
        return redirect(url_for("usuario"))

    if cita["estado"] == "Atendida":
        flash("No puedes eliminar una cita ya atendida porque forma parte de tu historial médico.", "warning")
        return redirect(url_for("usuario"))

    if request.method == "POST":
        try:
            cur = mysql.connection.cursor()
            cur.execute(
                "DELETE FROM citas WHERE id_cita = %s AND id_paciente = %s AND estado != 'Atendida'",
                (id, session["usuario_id"]),
            )
            eliminadas = cur.rowcount
            mysql.connection.commit()
            cur.close()
            if eliminadas == 0:
                flash("No se pudo eliminar la cita.", "error")
            else:
                flash("Cita médica eliminada correctamente.", "success")
            return redirect(url_for("usuario"))
        except Exception as e:
            flash(f"Error al eliminar la cita: {e}", "error")

    return render_template("eliminar_cita.html", cita=cita)


# ---------- Manejadores de Error ----------
@app.errorhandler(404)
def pagina_no_encontrada(_error):
    flash("La página solicitada no existe.", "warning")
    return redirect(url_for("index"))


@app.errorhandler(405)
def metodo_no_permitido(_error):
    flash("Acción no permitida por este método.", "warning")
    return redirect(url_for("index"))


@app.errorhandler(500)
def error_interno(_error):
    flash("Ocurrió un error interno en el servidor. Intenta de nuevo.", "error")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(debug=True)
