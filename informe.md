# Auditoría del backend de Taller Moreno
**Autor de la práctica:** Javier González Mejías. **Entorno:** copia de aula con datos de demostración. **Revisión original:** `c8d87622dc74deb9a3974217784137227eb42886`. **Rama de trabajo:** `codex/despliegue-seguro`.

## Índice
1. Alcance y método
2. Hallazgos sobre la versión original
3. Cómo solucionar cada vulnerabilidad (guía paso a paso)
4. Incidencias funcionales
5. Trazabilidad
6. Cómo revisar la evidencia
7. Evidencia visual recogida en la VM
8. Riesgo pendiente

## Alcance y método
Se revisaron los formularios PHP, el manejo de sesiones, las consultas, las subidas y descargas, las cuentas SQL y las dos entradas de Apache. Se siguió cada dato desde su origen hasta la operación que lo consume. La columna de impacto explica qué podría conseguirse si se cumplen las condiciones descritas. La evidencia original procede del código. La verificación posterior combina pruebas de regresión, acceso normal y casos rechazados. No se ejecutó una explotación sobre la versión vulnerable.

La severidad es cualitativa. Alta significa que el defecto puede afectar a cuentas, datos de otras personas o control de acceso. Media significa que el impacto depende de una exposición adicional o se limita principalmente a disponibilidad de información de soporte. No se asigna CVE a código propio sin una referencia publicada.

## Hallazgos sobre la versión original

| ID y severidad | Fuente y operación de destino | Condición e impacto posible | Corrección y comprobación |
|---|---|---|---|
| TM-01 · Alta · CWE-89 | `login.php:14` incorpora el correo al texto SQL. `panel.php:15,22` hace lo mismo con datos de formularios en UPDATE. | La entrada de un cliente puede cambiar el significado de una consulta y afectar a la autenticación o las citas. | Consultas preparadas y parámetros separados. El panel valida el número de cita y los estados. Verificado con acceso válido e inválido, cambio de estado, nota y rechazo de un estado fuera del catálogo. |
| TM-02 · Alta · CWE-79 | Una nota pasa del formulario a MariaDB y luego a la página del personal. `panel.php:44` la imprime sin codificar. | El navegador de otro empleado puede interpretar un texto almacenado como contenido de página. | Codificación al escribir HTML, también en nombres y campos de la tabla. El recorrido comprueba el texto con ampersand tanto en el cliente como en la nota. |
| TM-03 · Alta · CWE-384 | `login.php:6` acepta un identificador de sesión procedente de la URL. El acceso correcto conserva la sesión anterior. | Una identidad de sesión elegida antes del acceso puede seguir siendo válida después. | Sesiones solo por cookie, modo estricto y renovación al iniciar sesión. El recorrido compara los identificadores antes y después sin publicarlos. |
| TM-04 · Alta · CWE-916 / CWE-798 | `login.php:13` calcula MD5 y `setup.sql:32–33` crea cuentas con claves conocidas. | La información distribuida con el proyecto facilita el acceso si el operador conserva los valores de ejemplo. MD5 agrava el impacto de una lectura de los hashes. | Claves aleatorias por instalación y hash de contraseña de PHP. Se verifican el acceso con la clave local y el rechazo de credenciales incorrectas. En una instalación antigua es necesario cambiar las claves del personal al migrar. |
| TM-05 · Alta · CWE-22 / CWE-862 | `presupuesto.php:6` construye la ruta desde el parámetro del archivo y llama a readfile sin comprobar la sesión. | Una solicitud puede intentar leer información que no corresponde a un presupuesto autorizado. | Sesión del personal obligatoria, nombre con formato cerrado y directorio fuera de la raíz web. Las pruebas verifican la descarga válida, el 404 para un nombre ajeno y la redirección al login sin sesión. |
| TM-06 · Alta · CWE-434 | `subir.php:12` usa el nombre que envía el navegador para construir el destino. La cabecera del formulario no valida el contenido. | Un archivo inadecuado puede almacenarse con nombre controlado por el cliente. El impacto depende de la configuración del directorio y del intérprete. | Se limita el tamaño y las dimensiones, se decodifica JPEG/PNG y se vuelve a guardar como JPEG con nombre aleatorio fuera de la web. El recorrido recibe 201 para una imagen y 422 para un texto. |
| TM-07 · Media · CWE-209 / CWE-200 | `db.php:11` activa errores en pantalla y `info.php:3` publica el diagnóstico completo de PHP. | Un visitante puede conocer detalles internos del entorno y de errores de la aplicación. | Se desactivan los mensajes PHP en las respuestas y se limita el estado a un mensaje de disponibilidad tras iniciar sesión. Se comprueba la respuesta autenticada y la ausencia del panel en la web pública. |
| TM-08 · Alta · CWE-798 | `config.php:5,7` distribuye una contraseña SQL y un secreto fijo. | Una copia del repositorio revela los valores originales. Su efecto depende del alcance de la cuenta y de la exposición del servicio. | MariaDB utiliza la identidad Unix del proceso y no ofrece TCP. La cuenta de reservas solo inserta y lee las columnas necesarias para pedir y consultar una cita (no el resto de la tabla, y nada de la tabla `personal`). Se consultaron las concesiones y las escuchas reales, que figuran en las evidencias. |
| TM-09 · Alta · CWE-352 | Los POST de cambios de estado y notas en `panel.php` no comprueban que procedan de un formulario de esa sesión. | Un navegador con sesión abierta puede enviar una orden que el empleado no pretendía autorizar. | Token de formulario para login, escrituras, fotografía y salida. En la prueba del panel, sin token se obtiene 403 y con el token de la sesión se completa la escritura. |

## Cómo solucionar cada vulnerabilidad (guía paso a paso)

Esta sección detalla, hallazgo por hallazgo, los pasos concretos seguidos para corregirlo, de forma que la corrección sea reproducible por otra persona.

**TM-01 · Inyección SQL**
1. Localizar toda consulta que concatene datos de entrada en el texto SQL (`login.php:14`, `panel.php:15,22`).
2. Sustituir la concatenación por sentencias preparadas (PDO/mysqli) con marcadores de posición.
3. Vincular los valores de usuario como parámetros, nunca como texto SQL.
4. Validar además el dominio del dato (p. ej. el estado de una cita solo puede tomar un valor del catálogo cerrado).
5. Verificar con acceso válido, acceso inválido y un intento de inyección simple, confirmando que no altera el comportamiento.

**TM-02 · XSS almacenado**
1. Localizar los puntos donde se imprime contenido procedente de la base de datos sin codificar (`panel.php:44`).
2. Codificar toda salida HTML en el momento de imprimirla (equivalente a `htmlspecialchars`), incluidos nombres y notas.
3. Aplicar la misma codificación de forma consistente en el resto de plantillas.
4. Probar con un valor que contenga etiquetas HTML/JS y comprobar que se muestra como texto plano, no como código.

**TM-03 · Fijación de sesión**
1. Eliminar cualquier lectura de un identificador de sesión desde parámetros de la URL.
2. Configurar las cookies de sesión en modo estricto, solo por cookie.
3. Regenerar el identificador de sesión justo después de un login correcto.
4. Verificar que el identificador cambia tras el login y que uno fijado de antemano deja de ser válido.

**TM-04 · MD5 y credenciales de fábrica**
1. Sustituir el cálculo MD5 por un hash de contraseña con sal automática (equivalente a `password_hash`) al crear o cambiar una contraseña.
2. Usar su verificación correspondiente (`password_verify`) en el login, en vez de comparar hashes manualmente.
3. Eliminar las contraseñas de ejemplo fijas de `setup.sql`; generar una clave aleatoria distinta en cada instalación.
4. Documentar el primer arranque para que el operador cambie esas claves si no se generan solas.
5. Verificar que las claves antiguas ya no son válidas tras la migración y que las nuevas sí.

**TM-05 · Path traversal en descarga de presupuestos**
1. Exigir sesión de personal autenticada antes de ejecutar cualquier descarga.
2. Dejar de construir la ruta del archivo directamente a partir del parámetro recibido.
3. Validar el nombre contra un formato cerrado (p. ej. `PRES-2026-001.pdf`) y rechazar cualquier otro.
4. Mover los archivos fuera de la carpeta accesible por el servidor web.
5. Probar descarga válida (200), nombre fuera de formato o ajeno (404) y ausencia de sesión (redirección a login).

**TM-06 · Subida de fotos sin validar**
1. Añadir límite de tamaño y comprobar que el archivo es realmente una imagen, no solo por su extensión.
2. Decodificar la imagen con una librería de imagen y volver a codificarla (JPEG/PNG), descartando cualquier dato incrustado.
3. Generar un nombre de archivo aleatorio en el servidor, ignorando el que envía el navegador.
4. Guardar el resultado fuera de la carpeta pública del servidor web.
5. Probar con una imagen válida (201) y con un archivo de texto disfrazado de imagen (422).

**TM-07 · Exposición de información**
1. Desactivar la visualización de errores de PHP en pantalla; que queden solo en el registro interno.
2. Sustituir el diagnóstico completo de `info.php` por un mensaje simple de disponibilidad.
3. Restringir el acceso a `info.php` a quien tenga sesión de personal.
4. Probar que un error muestra una página genérica y que `info.php` sin sesión no revela nada sensible.

**TM-08 · Contraseña SQL fija**
1. Eliminar la contraseña y el secreto fijos de `config.php`.
2. Configurar la base de datos para aceptar conexiones solo por socket Unix local, con autenticación por identidad del sistema operativo, sin puerto de red abierto.
3. Crear una cuenta de base de datos con privilegios limitados a las columnas e instrucciones estrictamente necesarias, nunca acceso completo a las tablas.
4. Verificar los privilegios reales concedidos y confirmar que no hay ningún puerto de base de datos escuchando en la red.

**TM-09 · CSRF en el panel**
1. Generar un token aleatorio por sesión al iniciar sesión.
2. Incluir ese token como campo oculto en cada formulario que modifica datos (login, cambio de estado o nota, subida de foto, logout).
3. Comprobar en el servidor, en cada petición de escritura, que el token recibido coincide con el de la sesión; si falta o no coincide, responder con error y no ejecutar la acción.
4. Probar una petición sin token (rechazada) y una con el token correcto (se ejecuta).

## Incidencias funcionales
En el código original el panel y la subida consultaban la sesión sin iniciarla en esas peticiones. Se añadió un punto común de inicio de sesión y se verificó un recorrido entre páginas. El README mencionaba solicitudes de cita, pero la revisión de origen no incluía esa pantalla. El formulario público añade una solicitud sin exponer el panel. El alta de cliente y cita comparte una transacción. En la prueba de fallo se verifica que una cita no guardada tampoco deja un cliente huérfano.

## Trazabilidad
- `0f533e0`: corrige los flujos PHP, las credenciales de origen y los formularios. Incorpora el alta pública de citas.
- `1be845b`: separa la escritura de la cita en una función comprobable, configura la VM, los permisos, el frontal y los ensayos. La verificación de TM-08 depende también de este despliegue.
- `2bd4e2b`: ajusta el orden de arranque de SSH y la validación del cambio de política en la red del frontal.

## Cómo revisar la evidencia
El cambio `c40c347` distingue un número de cita inexistente de repetir un estado ya guardado. El recorrido comprueba también el caso de un empleado existente que escribe mal la contraseña, la ausencia de sesión posterior y el acceso con la correcta. [Salida registrada](evidencias/recorrido.txt)

Desde la copia Git, ejecutar `python tests/revision.py c8d8762` y `python tests/revision.py`. En el original aparecen 14 líneas coincidentes para ocho familias de patrones y en el código corregido ninguna. TM-09 se revisa por flujo y por la comprobación HTTP. Estos patrones no detectan vulnerabilidades desconocidas. El ZIP incluye los resultados originales y finales, la salida de PHPUnit, el recorrido HTTP y la comprobación de red.

## Evidencia visual recogida en la VM

Capturas tomadas directamente en la consola de la máquina virtual de la defensa y en el navegador del aula, que respaldan los hallazgos y las comprobaciones de las secciones anteriores.

![Identidad de la máquina virtual](_capturas/01-maquina-virtual.png)
Hostname, versión de Debian y memoria disponible de la VM de la defensa.

![Servicios activos y puertos en escucha](_capturas/02-servicios-y-puertos.png)
Los cuatro servicios necesarios están activos. Ningún puerto 3306 figura en la lista de escucha: confirma la corrección de TM-08, MariaDB solo acepta conexión por socket Unix.

![Aislamiento de red del frontal](_capturas/03-aislamiento.png)
Desde el espacio de red del frontal público solo se alcanza el puerto 9081 del servicio de reservas; el resto de destinos queda bloqueado.

![Resultado de las pruebas automáticas](_capturas/04-pruebas-php.png)
27 pruebas y 144 aserciones en verde tras aplicar las nueve correcciones.

![Formulario público de solicitud de cita](_capturas/tienda.png)
Aspecto actual del formulario público, sin exponer en ningún momento el panel de personal.

## Riesgo pendiente
Una avería de la VM detiene todo el taller. Una cuenta administrativa del anfitrión puede acceder al conjunto del laboratorio. El formulario público admite solicitudes repetidas y necesita límites de frecuencia y medidas contra el abuso antes de un servicio comercial. Las dos cuentas del taller comparten funciones y la pasarela de prácticas se reemplazaría por acceso individual con segundo factor. La instantánea facilita la defensa; una empresa necesitaría copias externas restauradas de prueba, supervisión y actualizaciones periódicas. No se hicieron pruebas de carga, intrusión activa ni integración con correo real.

