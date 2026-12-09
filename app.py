import re
from datetime import date, datetime
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, send_file, session, url_for
from flask_mysqldb import MySQL
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "clave_secreta_sistema_medico_2026"

# Configuración de conexión a MySQL
app.config["MYSQL_HOST"] = "localhost"
app.config["MYSQL_USER"] = "root"
app.config["MYSQL_PASSWORD"] = ""
app.config["MYSQL_DB"] = "sistema_medico"
app.config["MYSQL_CURSORCLASS"] = "DictCursor"

mysql = MySQL(app)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_REGEX = re.compile(r"^[0-9+\-\s()]{7,20}$")
ESTADOS_CITA = ("Pendiente", "Confirmada", "Atendida", "Cancelada")


# ---------- Decoradores de Sesión y Roles ----------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "usuario_id" not in session:
            flash("Debes iniciar sesión para continuar.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def role_required(*roles_permitidos):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "usuario_id" not in session:
                flash("Debes iniciar sesión para continuar.", "warning")
                return redirect(url_for("login"))
            if session.get("rol_nombre") not in roles_permitidos:
                flash("No tienes permisos para acceder a esa sección.", "error")
                return redirect(url_for("index"))
            return f(*args, **kwargs)
        return decorated
    return decorator


# ---------- Helpers de Validación ----------
def validar_usuario_form(form, es_registro=True):
    nombre = form.get("nombre", "").strip()
    correo = form.get("correo", "").strip().lower()
    telefono = form.get("telefono", "").strip()
    id_rol_raw = form.get("id_rol", "").strip()
    consultorio = form.get("consultorio", "").strip()
    horario = form.get("horario", "").strip()
    password = form.get("password", "")
    confirmar = form.get("confirmar", "")

    errores = []
    if len(nombre) < 3 or len(nombre) > 100:
        errores.append("El nombre debe tener entre 3 y 100 caracteres.")
    if not EMAIL_REGEX.match(correo) or len(correo) > 120:
        errores.append("Ingresa un correo electrónico válido.")
    if not PHONE_REGEX.match(telefono):
        errores.append("El teléfono debe tener entre 7 y 20 caracteres válidos.")

    if es_registro:
        if len(password) < 6:
            errores.append("La contraseña debe tener al menos 6 caracteres.")
        if password != confirmar:
            errores.append("Las contraseñas no coinciden.")

    try:
        id_rol = int(id_rol_raw)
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
    motivo = form.get("motivo", "").strip()
    sintomas = form.get("sintomas", "").strip()

    errores = []
    try:
        id_doctor = int(id_doctor_raw)
    except ValueError:
        id_doctor = None
        errores.append("Selecciona un médico general válido.")

    try:
        fecha_obj = datetime.strptime(fecha_raw, "%Y-%m-%d").date()
        if fecha_obj < date.today():
            errores.append("La fecha de la cita no puede ser anterior a hoy.")
    except ValueError:
        errores.append("Ingresa una fecha válida (AAAA-MM-DD).")

    try:
        datetime.strptime(hora_raw, "%H:%M")
    except ValueError:
        errores.append("Ingresa una hora válida (HH:MM).")

    if len(motivo) < 3 or len(motivo) > 150:
        errores.append("El motivo de consulta debe tener entre 3 y 150 caracteres.")

    if len(sintomas) > 500:
        errores.append("Los síntomas no deben superar los 500 caracteres.")

    datos = {
        "id_doctor": id_doctor,
        "fecha": fecha_raw,
        "hora": hora_raw,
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
    if "usuario_id" in session:
        rol = session.get("rol_nombre")
        if rol == "Administrador":
            return redirect(url_for("admin"))
        if rol == "Doctor":
            return redirect(url_for("doctor"))
        return redirect(url_for("usuario"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "usuario_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        correo = request.form.get("correo", "").strip().lower()
        password = request.form.get("password", "")

        if not EMAIL_REGEX.match(correo) or not password:
            flash("Ingresa un correo válido y tu contraseña.", "error")
            return render_template("login.html", correo=correo)

        try:
            cur = mysql.connection.cursor()
            cur.execute(
                """
                SELECT u.id_usuario, u.nombre, u.correo, u.telefono, u.password, u.id_rol,
                       u.consultorio, u.horario, r.nombre_rol
                FROM usuarios u
                INNER JOIN roles r ON u.id_rol = r.id_rol
                WHERE u.correo = %s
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
            session["usuario_id"] = user["id_usuario"]
            session["usuario_nombre"] = user["nombre"]
            session["usuario_correo"] = user["correo"]
            session["usuario_telefono"] = user["telefono"]
            session["rol_id"] = user["id_rol"]
            session["rol_nombre"] = user["nombre_rol"]

            flash(f"Bienvenido, {user['nombre']}.", "success")
            return redirect(url_for("index"))

        flash("Correo o contraseña incorrectos.", "error")
        return render_template("login.html", correo=correo)

    return render_template("login.html")


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if "usuario_id" in session:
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

            cur.execute("SELECT id_usuario FROM usuarios WHERE correo = %s", (datos["correo"],))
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
    nombre = request.form.get("nombre", "").strip()
    telefono = request.form.get("telefono", "").strip()
    password = request.form.get("password", "")
    confirmar = request.form.get("confirmar", "")

    errores = []
    if len(nombre) < 3 or len(nombre) > 100:
        errores.append("El nombre debe tener entre 3 y 100 caracteres.")
    if not PHONE_REGEX.match(telefono):
        errores.append("El teléfono debe tener entre 7 y 20 caracteres válidos.")
    if password or confirmar:
        if len(password) < 6:
            errores.append("La nueva contraseña debe tener al menos 6 caracteres.")
        if password != confirmar:
            errores.append("Las contraseñas no coinciden.")

    if errores:
        for err in errores:
            flash(err, "error")
        return redirect(url_for("index"))

    try:
        cur = mysql.connection.cursor()
        if password:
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
    q = request.args.get("q", "").strip()
    rol_filtro = request.args.get("rol", "").strip()
    tab = request.args.get("tab", "usuarios").strip()
    usuarios_lista = []
    roles = []
    consultorios = []
    horarios = []
    citas_lista = []
    resumen = {"usuarios": 0, "doctores": 0, "pacientes": 0, "citas": 0}

    try:
        cur = mysql.connection.cursor()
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

        cur.execute("SELECT id_rol, nombre_rol FROM roles ORDER BY id_rol ASC")
        roles = cur.fetchall()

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

        cur.execute("SELECT id_usuario FROM usuarios WHERE correo = %s", (datos["correo"],))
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
        cur.execute("SELECT id_usuario FROM usuarios WHERE id_usuario = %s", (id,))
        if not cur.fetchone():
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
            "SELECT id_usuario FROM usuarios WHERE correo = %s AND id_usuario != %s",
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

        flash("Datos del usuario actualizados correctamente.", "success")
    except Exception as e:
        flash(f"Error al actualizar el usuario: {e}", "error")

    return redirect(url_for("admin", tab="usuarios"))


@app.route("/admin/usuarios/editar-password/<int:id>", methods=["POST"])
@role_required("Administrador")
def admin_editar_password(id):
    password = request.form.get("password", "")
    confirmar = request.form.get("confirmar", "")

    if len(password) < 6:
        flash("La nueva contraseña debe tener al menos 6 caracteres.", "error")
        return redirect(url_for("admin", tab="usuarios"))
    if password != confirmar:
        flash("Las contraseñas no coinciden.", "error")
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
    nombre = request.form.get("nombre_consultorio", "").strip()
    if len(nombre) < 3 or len(nombre) > 50:
        flash("El nombre del consultorio debe tener entre 3 y 50 caracteres.", "error")
        return redirect(url_for("admin", tab="catalogos"))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_consultorio FROM consultorios WHERE nombre_consultorio = %s", (nombre,))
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
    descripcion = request.form.get("descripcion_horario", "").strip()
    if len(descripcion) < 5 or len(descripcion) > 100:
        flash("La descripción del horario debe tener entre 5 y 100 caracteres.", "error")
        return redirect(url_for("admin", tab="catalogos"))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_horario FROM horarios WHERE descripcion_horario = %s", (descripcion,))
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
        mysql.connection.commit()
        cur.close()
        flash("Cita eliminada correctamente.", "success")
    except Exception as e:
        flash(f"No se pudo eliminar la cita: {e}", "error")

    return redirect(url_for("admin", tab="citas"))


# ---------- Panel de Doctor (Médico General) ----------
@app.route("/doctor")
@role_required("Doctor")
def doctor():
    q = request.args.get("q", "").strip()
    estado_filtro = request.args.get("estado", "").strip()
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
    consultorio = request.form.get("consultorio", "").strip()
    horario = request.form.get("horario", "").strip()

    if len(consultorio) < 2 or len(consultorio) > 50:
        flash("El consultorio debe tener entre 2 y 50 caracteres.", "error")
        return redirect(url_for("doctor"))
    if len(horario) < 5 or len(horario) > 100:
        flash("El horario debe tener entre 5 y 100 caracteres.", "error")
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
    diagnostico = request.form.get("diagnostico", "").strip()
    receta = request.form.get("receta", "").strip()

    if len(diagnostico) < 5:
        flash("El diagnóstico debe tener al menos 5 caracteres.", "error")
        return redirect(url_for("doctor"))
    if len(receta) < 3:
        flash("La receta o indicaciones deben tener al menos 3 caracteres.", "error")
        return redirect(url_for("doctor"))

    try:
        cur = mysql.connection.cursor()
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

    return render_template(
        "usuarios.html",
        citas=citas,
        doctores=doctores,
        resumen=resumen,
        estado_filtro=estado_filtro,
        estados=ESTADOS_CITA,
        hoy=date.today().isoformat(),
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
            SELECT u.id_usuario
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.id_usuario = %s AND r.nombre_rol = 'Doctor'
            """,
            (datos["id_doctor"],),
        )
        if not cur.fetchone():
            cur.close()
            flash("El médico seleccionado no es válido.", "error")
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

    if request.method == "POST":
        datos, errores = validar_cita_form(request.form)
        if errores:
            for err in errores:
                flash(err, "error")
            datos["id_cita"] = id
            return render_template("editar_cita.html", cita=datos, doctores=doctores, hoy=date.today().isoformat())

        try:
            cur = mysql.connection.cursor()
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
                datos["hora_str"] = datos["hora"]
                return render_template("editar_cita.html", cita=datos, doctores=doctores, hoy=date.today().isoformat())

            cur.execute(
                """
                UPDATE citas
                SET id_doctor = %s, fecha = %s, hora = %s, motivo = %s, sintomas = %s
                WHERE id_cita = %s AND id_paciente = %s
                """,
                (
                    datos["id_doctor"],
                    datos["fecha"],
                    datos["hora"],
                    datos["motivo"],
                    datos["sintomas"],
                    id,
                    session["usuario_id"],
                ),
            )
            mysql.connection.commit()
            cur.close()
            flash("Cita médica actualizada correctamente.", "success")
            return redirect(url_for("usuario"))
        except Exception as e:
            flash(f"Error al actualizar la cita: {e}", "error")

    if cita.get("hora") is not None:
        cita["hora_str"] = str(cita["hora"])[:5]
        if len(cita["hora_str"]) == 4:
            cita["hora_str"] = "0" + cita["hora_str"]
    else:
        cita["hora_str"] = ""

    return render_template("editar_cita.html", cita=cita, doctores=doctores, hoy=date.today().isoformat())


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

    if request.method == "POST":
        try:
            cur = mysql.connection.cursor()
            cur.execute(
                "DELETE FROM citas WHERE id_cita = %s AND id_paciente = %s",
                (id, session["usuario_id"]),
            )
            mysql.connection.commit()
            cur.close()
            flash("Cita médica eliminada correctamente.", "success")
            return redirect(url_for("usuario"))
        except Exception as e:
            flash(f"Error al eliminar la cita: {e}", "error")

    return render_template("eliminar_cita.html", cita=cita)


if __name__ == "__main__":
    app.run(debug=True)
