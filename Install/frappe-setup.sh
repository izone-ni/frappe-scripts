#!/usr/bin/env bash
# =============================================================================
#  iZone Enterprise  ::  bashcore-frappe.sh  ::  v16.0.16
#  https://github.com/izone-ni/frappe-scripts
#  Despliegue automatizado + hardening de Frappe 15 y 16 / ERPNext
#  Base: Ubuntu 24.04 LTS   Refs: CIS Ubuntu 24.04 v1.0.0, CIS NGINX v3.0.0
#
#  USO:
#     sudo -i
#     bash bashcore-frappe16-v2.sh              # instalación / reanudación
#     bash bashcore-frappe16-v2.sh --status     # ver qué pasos van completados
#     bash bashcore-frappe16-v2.sh --reset      # olvidar el progreso y empezar
#     bash bashcore-frappe16-v2.sh --atajos     # comandos cortos para bench
#     bash bashcore-frappe16-v2.sh --https      # activar/cambiar/quitar HTTPS
#
#  ENTORNO: VM, hardware físico o CONTENEDOR LXC de Proxmox (CT).
#  El script detecta el entorno y se adapta. En un CT hay operaciones que el
#  kernel del host NO delega al contenedor; se detallan en 'AJUSTES EN EL
#  NODO PROXMOX' al final de esta cabecera.
#
#  CAMBIOS v16.0.16 (HTTPS también por la IP del servidor):
#   CAUSA: con HTTPS, https://<IP> daba 'Not Found: <IP> does not exist'.
#   HTTPS activa dns_multitenant, y en ese modo Nginx le pasa a Frappe el
#   host pedido: Frappe buscaba un sitio llamado como la IP. El diagnóstico
#   decía OK porque sólo probaba por el nombre del sitio.
#
#   [I1] Al activar HTTPS, las IP del servidor se declaran como dominios del
#        sitio con su mismo certificado ('domains' en site_config.json, lo
#        mismo que 'bench setup add-domain'): bench genera un map de Nginx
#        IP → sitio. Al volver a HTTP se quitan. Una IP que ya es de otro
#        sitio del bench no se toca. Por IP el navegador avisa siempre: el
#        certificado es para el nombre.
#   [I2] El diagnóstico y la comprobación de '--https' prueban también
#        https://<IP>/. Un servidor con HTTPS de la v16.0.15 se arregla
#        volviendo a aplicar su HTTPS con '--https'.
#
#  CAMBIOS v16.0.15 (HTTPS: Let's Encrypt o autofirmado):
#   CAUSA: el sitio sólo se servía por HTTP. Para cifrarlo había que hacerlo
#   a mano y 'bench setup lets-encrypt' no sirve desatendido: pide
#   confirmación, para Nginx y mete un cron en root.
#
#   REGLA: sólo se AÑADEN cosas. Quien elige HTTP (la opción por defecto)
#   obtiene exactamente la instalación de la v16.0.14.
#   [H1] Pregunta 11/11: HTTP, HTTPS con Let's Encrypt o HTTPS autofirmado.
#        Las preguntas pasan de 10 a 11.
#   [H2] FASE 7.6: aplica el certificado al final, con Nginx ya sirviendo.
#        Si Let's Encrypt falla, el operador elige: seguir en HTTP,
#        reintentar o detener (relanzar continúa desde el certificado). La
#        respuesta se lee de /dev/tty: la entrada del script está cerrada
#        (exec 0</dev/null) desde la confirmación.
#   [H3] '--https' y la opción 6 del menú (Salir pasa al 7): activar,
#        cambiar o quitar HTTPS en un servidor ya instalado.
#   [H4] El certificado se declara en site_config.json y lo aplica
#        'bench setup nginx': sobrevive a regenerar la configuración y a
#        '--reparar'. bench sólo lo aplica en modo dns_multitenant, así que
#        se activa con HTTPS (y se desactiva al volver a HTTP si lo activó
#        el script). Si 'nginx -t' falla, se restaura lo anterior.
#   [H5] Socket.io valida las sesiones por 127.0.0.1 (webserver_host): con
#        un autofirmado, Node rechazaba el certificado del propio sitio.
#   [H6] Validación final, diagnóstico y '--reparar' entienden HTTPS: con él
#        el 80 responde 301, que antes se contaba como fallo. '--reparar'
#        regenera un autofirmado borrado o vencido y renueva Let's Encrypt.
#   [H7] La desinstalación borra los certificados del sitio, y certbot sólo
#        si lo instaló este script. '--diag' añade 11-https.txt (sin claves).
#
#  CAMBIOS v16.0.14 (atajos para todos los comandos de bench):
#   CAUSA: los atajos sólo cubrían los comandos del día a día; el resto
#   había que escribirlo con 'b'. Y 'add app enlace rama' se leía raro.
#
#   [T8] Cada comando de bench 5.31 y de Frappe 16 tiene un atajo con su mismo
#        nombre: 'set-admin-password X' = 'bench --site <sitio> set-admin-password X'.
#        Sólo si el nombre está libre: si ya es un programa del sistema, un
#        alias o una función (rm, find, install, pip...), no se toca y se
#        llega al comando con 'b <nombre>'.
#   [T9] Los que borran datos o cambian producción (drop-site, reinstall,
#        restore, uninstall-app, update, 'setup production'...) piden
#        confirmación: escribir el nombre del sitio, o 'si'.
#   [T10] 'add' pasa a llamarse 'add-app <enlace> [rama]'.
#   [T11] 'atajos' lista todos; 'atajos <texto>' filtra y dice qué ejecuta cada uno.
#   ATAJOS_VERSION 3: '--atajos' reemplaza el archivo y deja copia .bak.
#
#  CAMBIOS v16.0.13 (atajos: el sitio activo no se encontraba):
#   CAUSA: en Frappe 15 y 16, 'bench use' guarda el sitio como default_site
#   en sites/common_site_config.json, no en sites/currentsite.txt. Los atajos
#   sólo leían currentsite.txt y respondían "No hay sitio activo" en un
#   servidor recién instalado, aunque el sitio sí estaba fijado.
#
#   [T5] _fa_sitio busca el sitio en este orden: FRAPPE_SITE, default_site,
#        currentsite.txt y, si el bench sólo tiene uno, ese.
#   [T6] Los atajos de un sitio aceptan otro como argumento, sólo para esa
#        orden: 'migrate otro.local', 'deploy otro.local', 'maint on otro.local'.
#        Un sitio que no existe es un error: nunca se aplica al activo.
#   [T7] ATAJOS_VERSION 2: '--atajos' reemplaza el archivo de los servidores
#        con la v1 y deja la anterior en ~/.frappe-atajos.sh.bak.
#
#  CAMBIOS v16.0.12 (atajos de bench):
#   CAUSA: cada comando de bench obliga a entrar en el bench y a repetir el
#   sitio: 'cd ~/frappe-bench && bench --site izone.frappe.software migrate'.
#   Se escribe decenas de veces al día.
#
#   REGLA: sólo se AÑADEN líneas. De lo existente cambian tres cosas: en el
#   menú principal la opción 5 pasa a ser Atajos y Salir pasa al 6 (también
#   como respuesta por defecto), la desinstalación borra además los atajos y
#   el resumen final los menciona. bench sigue funcionando exactamente igual:
#   los atajos son funciones con nombres propios, no lo sustituyen.
#
#   [T1] ~/.frappe-atajos.sh: migrate, build, restart, clear-cache, console,
#        fdb, list-apps, version, backup, doctor, maint, scheduler, fwatch,
#        add, install-app, deploy, logs, estado, sitio, bcd, llaves, atajos
#        y el comodín 'b' para cualquier otro comando de bench.
#   [T2] El sitio sale de FRAPPE_SITE o, si está vacía, de
#        sites/currentsite.txt, que escribe 'bench use'. 'sitio <nombre>' lo
#        cambia también para las sesiones siguientes.
#   [T3] Se instalan al final del despliegue, con '--atajos' o con la opción
#        5 del menú. Idempotente: si ya están, no se duplica nada; si cambió
#        su contenido, se reemplaza y queda copia en ~/.frappe-atajos.sh.bak.
#   [T4] 'llaves' crea N llaves ed25519, cada una con su contraseña (la pide
#        ssh-keygen; nunca pasa por -N, que la dejaría visible en 'ps'), y su
#        bloque Host en ~/.ssh/config sin duplicar los que ya existen.
#
#  CAMBIOS v16.0.11 (arm64: Raspberry Pi con Ubuntu 26.04):
#   CAUSA: hacía falta instalar Frappe 16 en arm64 (Raspberry Pi 5, Ubuntu
#   26.04). Lo esencial ya funcionaba: el .deb de wkhtmltopdf se elige con
#   ${ARCH}, y MariaDB 11.8.8, Node 24, Python 3.14 y los wheels con C se
#   publican para arm64 (comprobado contra cada fuente). Faltaban los ajustes
#   propios de una placa con poca RAM, sin reloj con batería y en microSD.
#
#   REGLA: todo va en bloques 'if [[ "$ARCH" == "arm64" ]]' marcados [ARM].
#   En amd64 el script hace exactamente lo mismo que en v16.0.10: este cambio
#   sólo AÑADE líneas; no modifica ni borra ninguna existente.
#
#   [A1] Fase 0: placa, páginas del kernel (avisa si no son de 4 KB), raíz en
#        microSD y espera de hasta 90 s a que NTP sincronice el reloj: sin
#        hora correcta, apt rechaza los repositorios con "not valid yet".
#   [A2] En microSD, si hace falta swap, 2 GB en vez de 4.
#   [A3] zz-arm64.cnf: innodb_buffer_pool_size al 25 % de la RAM (2 GB con
#        8 GB). La desinstalación lo retira.
#   [A4] gunicorn_workers: uno por cada 2 GB de RAM (4 con 8 GB, en vez de los
#        9 de bench), en common_site_config.json: sobrevive a 'bench setup
#        supervisor' y a '--reparar'.
#   [A5] wkhtmltopdf: si el build 0.12.6.1-2 no queda operativo, se prueba el
#        0.12.6.1-3. Ubuntu 26.04 ya no trae el paquete wkhtmltopdf.
#   [A6] Los dos resúmenes muestran la arquitectura y la placa.
#
#   VIGILAR: falta la prueba en una Pi real. Los tiempos límite de la fase de
#   usuario (bench init 60 min, build 40 min) son los de amd64 y en microSD
#   pueden quedarse cortos. [A3] y el swap de [A2] sólo actúan en una
#   instalación nueva: 'fase2_config' y 'swap' tienen checkpoint.
#
#  CAMBIOS v16.0.10 (banner del cliente igual al de iZone, nombre sin límite):
#   CAUSA: la pregunta 1/10 cortaba el nombre de la empresa a 24 caracteres
#   sólo para que cupiera en el encabezado, y el banner lo recortaba además a
#   14 letras. "Astro Industrial Park S.A" no se podía escribir. Y el banner
#   del cliente usaba una fuente propia de 5 filas, distinta de la de iZone.
#
#   [B1] Sin máximo en la pregunta 1/10: el nombre se guarda y se muestra
#        completo. Sigue el mínimo de 2 y el veto a comillas (ver ARQUITECTURA
#        §8, deuda 4).
#   [B2] banner_empresa usa la fuente de banner_izone (ANSI Shadow, FONT_SOMBRA)
#        con la primera letra en cian, como el logotipo de iZone.
#   [B3] Si el nombre no cabe en BANNER_MAX (76) columnas, el banner muestra
#        sus siglas sin forma jurídica ni conectores ("Astro Industrial Park
#        S.A" -> AIP) y debajo el nombre completo espaciado, como el
#        "E N T E R P R I S E" de iZone. Una sola palabra larga se recorta.
#   [B4] /etc/issue.net sigue en ASCII (los clientes SSH no siempre muestran
#        UTF-8 antes de autenticarse), pero con las mismas siglas y subtítulo.
#
#   VIGILAR: las tablas de resumen recortan a 43 caracteres con "..." (es su
#   ancho fijo); el nombre completo está en el archivo de metadatos.
#
#  CAMBIOS v16.0.9 (sólo Frappe 15/16 y varias llaves SSH):
#   CAUSA: Frappe 13 y 14 ya no tienen soporte y sólo se daban por
#   compatibles con Ubuntu 18.04-22.04, que este script no valida. Ofrecerlas
#   era prometer un despliegue que nadie prueba. Y la pregunta 4/10 aceptaba
#   UNA llave: con el acceso por contraseña desactivado, la llave de un
#   segundo operador o la de respaldo había que añadirla a mano después.
#
#   [K1] Fuera la 13 y la 14 de la matriz FV_*, de los bucles de versiones y
#        del banner. El menú de versiones se sigue construyendo desde la matriz.
#   [K2] La pregunta 4/10 acepta hasta MAX_LLAVES_SSH (8) llaves, con la misma
#        validación: regex y 'ssh-keygen -l', que es quien decide. Tras cada
#        una muestra la huella y pregunta si añadir otra. Los duplicados
#        exactos se descartan con aviso. Al menos una es obligatoria.
#   [K3] SSH_PUBKEY pasa a ser el array SSH_PUBKEYS. 'fase1_llaves' escribe
#        todas, una por línea, sin duplicar las que ya estuvieran.
#   [K4] Con 'fase1_llaves' ya completado, las llaves de esta ejecución se
#        añaden igual. Antes el checkpoint habría dejado fuera una llave nueva
#        escrita en una reanudación.
#   [K5] El resumen muestra cuántas llaves hay y la huella de cada una.
#   [K6] Redacción de menús y preguntas: verbo primero, una idea por línea y
#        errores que dicen qué pasó y qué hacer.
#
#   VIGILAR: un servidor con Frappe 13/14 ya instalado sigue pudiendo usar
#   '--reparar' y el diagnóstico (no dependen de la versión), pero el
#   instalador ya no puede reanudarlo. Y si se añade una versión nueva, la
#   lista '16 15' sigue escrita a mano en validar_so y menu_version.
#
#  CAMBIOS v16.0.7 (Socket.io en BACKOFF: "node not found"):
#   SÍNTOMA: el sitio responde 200 y seis de los siete procesos están RUNNING,
#   pero 'frappe-bench-node-socketio' queda en BACKOFF con
#       Error: Cannot start socketio: node not found
#   mientras 'node -v' en la sesión del operador responde v24 sin problema.
#   Se pierden notificaciones, chat, progreso de trabajos en vivo y los avisos
#   de documento modificado. Como el sitio sigue dando 200, el fallo no salta
#   en ninguna comprobación.
#
#   CAUSA: node lo instala nvm en el home del usuario y sólo está en el PATH
#   de un shell de LOGIN (lo carga .bashrc). Supervisor ejecuta
#   'bench socketio' como el usuario pero SIN shell de login, así que necesita
#   enlaces globales. La Fase 7.1 los creaba leyendo ~/.bashcore_node_path...
#   y la limpieza final BORRABA ese archivo. En cualquier reejecución la fase
#   se quedaba sin fuente, avisaba y seguía: /usr/bin/node nunca se creaba.
#
#   [S1] resolver_node(): cuatro fuentes en cascada —el rastro de la fase de
#        usuario, un shell de login del usuario, las versiones de nvm en disco
#        y un node del sistema— y enlazar_node(), idempotente.
#   [S2] La limpieza final ya no borra .bashcore_node_path. No es un secreto y
#        es la fuente que necesitan la Fase 7.1 y '--reparar'.
#   [S3] '--reparar' repara los enlaces de node y verifica Socket.io.
#   [S4] La validación final comprueba /usr/bin/node y Socket.io RUNNING. Antes
#        daba el despliegue por bueno con Socket.io muerto.
#   [S5] El script de arranque espera a que el socket de supervisord RESPONDA
#        en vez de dormir 5 segundos: de ahí el
#        FileNotFoundError ... supervisor/xmlrpc.py:557 del primer reinicio.
#
#  CAMBIOS v16.0.6 (contraseñas con cualquier carácter):
#   Las tres preguntas de contraseña rechazaban comillas, backslash, backtick,
#   '$', ':' y espacios. No era prudencia de más: sin arreglar antes a QUIEN
#   consume la contraseña, aceptarlas rompe la instalación.
#   [C1] .bashcore.env se escribía como VAR='${VAR}'. Una comilla simple
#        partía la asignación y el 'source' de la fase de usuario ejecutaba el
#        resto de la línea como código: no era sólo un fallo, era ejecución
#        arbitraria a partir de una contraseña. Ahora cada valor pasa por
#        sh_quote() ('\'' para la comilla), el único entrecomillado que no
#        reinterpreta nada.
#   [C2] El hardening SQL insertaba PASSWORD('${DB_ROOT_PASS}'): una comilla o
#        un backslash partían la sentencia. Ahora entra por sql_quote() y el
#        archivo fija el sql_mode de la sesión, para que el escape con
#        backslash sea determinista aunque el servidor traiga
#        NO_BACKSLASH_ESCAPES.
#   [C3] Quitadas las tres listas de caracteres prohibidos. Sólo queda el
#        mínimo de 12 y la confirmación. Los espacios al principio o al final
#        se avisan —son invisibles— pero se aceptan.
#   [C4] El ':' de chpasswd nunca fue un problema: parte por el PRIMER ':',
#        así que la contraseña se aplica entera.
#   [C5] El enmascarado del paquete --diag usaba la contraseña como expresión
#        regular en grep y sed. Con un '.' o un '*' podía no encontrarla y
#        dejarla escrita en el .tar.gz. Ahora la búsqueda es literal.
#
#   Sin tocar: 'mariadb -p"$DB_ROOT_PASS"' y el array NS_ARGS ya eran seguros
#   para cualquier carácter, porque son argumentos entrecomillados y en este
#   script no hay un solo 'eval'.
#
#  CAMBIOS v16.0.5 (el asistente de instalación):
#   [U1] El menú de versiones ofrecía las cuatro ramas en cualquier sistema.
#        Ahora se construye con las compatibles con el SO detectado; si no hay
#        ninguna, lo dice y no deja empezar.
#   [U2] La pregunta 10/10 estaba escrita a mano con las apps de Frappe 16, así
#        que al instalar la 13 ofrecía HRMS y Lending —que no tienen rama en esa
#        versión— y el fallo aparecía 40 minutos después, en 'bench get-app'.
#        El menú se construye ahora desde FV_APPS de la rama elegida.
#        (Desde v16.0.9 sólo quedan la 15 y la 16, con las mismas cuatro apps.)
#   [U3] Una pregunta por pantalla. Antes se acumulaban los dos menús, la matriz
#        de compatibilidad y las diez preguntas, y al llegar al resumen no se
#        veía nada de lo contestado.
#   [U4] La barra de progreso decía "Frappe 16" instalara lo que instalara.
#   [U5] Compatibilidad binaria: fuera "probado en / tolerado en / COMBINACIÓN
#        PROBADA". Si es compatible, sigue sin ruido; si no, explica qué versión
#        de Python y Node exige la rama y por qué el sistema no las tiene, lista
#        las versiones que sí sirven y espera Enter (o SEGUIR para forzar).
#   [U6] Los dos resúmenes —el previo y el final— salen en tabla.
#   [U7] Una sola cadena de versión, VERSION_SCRIPT. Convivían v2.3.0 en la
#        cabecera y v1.0.0 en el banner y en el log: por una captura de pantalla
#        era imposible saber qué versión había corrido.
#   [U8] '${a^}' imprimía "Erpnext" y "Hrms". Y el rótulo de actividad de una
#        fase seguía en pantalla durante la siguiente ("instalando dependencias
#        del entorno" mientras descargaba ERPNext).
#
#  CAMBIOS v2.3.0 (nginx habilitado pero incapaz de arrancar):
#   SÍNTOMA: tras habilitar nginx seguía sin escuchar en el 80. 'nginx -t':
#       [emerg] "server_tokens" directive is duplicate in
#               /etc/nginx/conf.d/00-bashcore-hardening.conf:6
#   El navegador da el MISMO ERR_CONNECTION_REFUSED que cuando el servicio no
#   estaba habilitado, así que es fácil creer que el arreglo anterior falló.
#   Son dos fallos distintos con el mismo síntoma: uno impedía que nginx
#   arrancara SOLO, este impide que arranque en absoluto.
#
#   CAUSA: la Fase 7.3 tiene dos caminos para el hardening — inyectarlo dentro
#   de nginx.conf, o escribir conf.d/00-bashcore-hardening.conf. Un despliegue
#   que pasó por una versión con el primero y luego por otra con el segundo
#   acaba con 'server_tokens' definido DOS VECES en el mismo contexto http.
#   Y a diferencia de 'log_format main', que sí se comprobaba antes de
#   escribirlo, 'server_tokens' se escribía siempre a ciegas.
#
#   [N1] 'server_tokens' sale del heredoc: ahora se añade sólo si nadie lo ha
#        definido ya, con la misma comprobación que 'log_format main'.
#   [N2] Antes de escribir el snippet de conf.d se retira el bloque
#        BASHCORE-HARDENING incrustado en nginx.conf (copia en
#        nginx.conf.antes-de-limpiar). Tener los dos es el origen del choque.
#   [N3] '--reparar' incluye un saneador: lee el error de 'nginx -t', localiza
#        la directiva duplicada y la comenta —incluidas las que ocupan varias
#        líneas—, repitiendo hasta que la configuración valide. Sólo toca
#        archivos creados por este script; ante configuración ajena se detiene
#        y lo dice, en vez de estropear algo que no es suyo.
#
#  CAMBIOS v2.2.0 (el script diagnosticaba pero no reparaba):
#   [P1] Nueva acción '--reparar' y opción 3 del menú: arregla el arranque de
#        un despliegue YA instalado sin hacer las 10 preguntas, sin apt y sin
#        tocar MariaDB, el sitio ni el sudoers. Idempotente.
#        MOTIVO: relanzar el instalador para aplicar la FASE 7.5 obligaba a
#        recontestar las 10 preguntas, y la línea 2677
#            if is_done fase2_secure && db_try socket-pass && db_try tcp-pass
#        revalida la contraseña de root de MariaDB: si no coincide con la del
#        despliegue original, el script muere en la Fase 2 y NUNCA llega a la
#        FASE 7.5. Se contestaban diez preguntas para no arreglar nada.
#   [P2] BUG "HTTP 000000": curl con -w '%{http_code}' YA imprime '000' cuando
#        no conecta, y ADEMÁS sale con código != 0, así que el '|| echo 000'
#        concatenaba un segundo 000. Afectaba al diagnóstico y a la validación
#        final. Se recorta a 3 caracteres.
#   [P3] Paquete '--diag' de 512 bytes sin que nada avisara: 'du -h' informa
#        BLOQUES EN DISCO, no bytes. Ahora se imprime el tamaño real con
#        'stat -c %s', un manifiesto con el tamaño de cada archivo recogido, y
#        un aviso explícito cuando el paquete baja de 2 KB.
#   [P4] El resumen del diagnóstico ofrece '--reparar' cuando encuentra fallos:
#        antes sólo sabía sugerir '--diag', que no arregla nada.
#
#  CAMBIOS v2.1.0 (el sitio no volvía tras apagar y encender la máquina):
#   SÍNTOMA: el despliegue terminaba con las validaciones en verde y el sitio
#   respondía. Al reiniciar, el navegador daba ERR_CONNECTION_REFUSED: NADA
#   escuchaba en el puerto 80.
#
#   CAUSA RAÍZ, en esta misma Fase 7:
#       systemctl enable --now mariadb          <- habilitado
#       systemctl enable --now redis-server     <- habilitado
#       systemctl enable --now supervisor       <- habilitado
#       systemctl reload nginx || systemctl restart nginx   <- NUNCA 'enable'
#   nginx era el único servicio que jamás se habilitaba. En una VM no se nota,
#   porque el postinst del .deb de Ubuntu habilita la unidad por su cuenta; en
#   una plantilla LXC ese postinst suele correr con policy-rc.d denegando
#   acciones de systemd y el 'enable' se pierde EN SILENCIO.
#   Y la validación final lo daba por bueno porque comprobaba 'is-active'
#   (está corriendo AHORA) y nunca 'is-enabled' (volverá tras reiniciar).
#
#   [R1] 'systemctl enable nginx' antes del reload, y una FASE 7.5 que habilita
#        explícitamente los cinco servicios y COMPRUEBA el resultado.
#   [R2] Segunda bomba de relojería, causa del 502 intermitente tras reboot:
#        la unidad de supervisor de Ubuntu declara sólo
#            After=network.target nss-lookup.target
#        así que lanza los gunicorn y los workers ANTES de que MariaDB acepte
#        conexiones. Los procesos mueren, supervisor agota sus 3 'startretries'
#        en segundos y los deja en FATAL PARA SIEMPRE. Se corrige con drop-ins
#        de orden (After/Wants mariadb+redis) y Restart=on-failure.
#   [R3] startretries=10 / startsecs=10 en los programas de supervisor: 3
#        intentos se agotan antes de que termine la recuperación de InnoDB
#        tras un apagado sucio. OJO: 'bench setup supervisor' REGENERA
#        config/supervisor.conf y borra el ajuste.
#   [R4] Unidad 'frappe-boot.service': 'After=mariadb.service' sólo garantiza
#        que systemd LANZÓ MariaDB, no que la base de datos esté lista. Esta
#        unidad espera hasta 5 min a que la BD responda de verdad, rearranca el
#        grupo de Supervisor, levanta nginx si su config valida y deja el
#        resultado en /var/log/frappe-boot.log.
#   [R5] La validación final comprueba ahora 'is-enabled' de los cuatro
#        servicios y de frappe-boot.service.
#   [R6] Recordatorio en CT: si el contenedor no arranca con el nodo, nada de
#        lo anterior importa.  EN EL HOST:  pct set <VMID> --onboot 1
#
#  CAMBIOS v11 (el prompt "[sudo] password for sysadmin" que bloqueaba init):
#   CAUSA, en bench/utils/bench.py:340
#       supervisor_status = get_cmd_output("supervisorctl status")
#       except CalledProcessError:
#           sudo = "sudo "
#           supervisor_status = get_cmd_output("sudo supervisorctl status")
#   Supervisor se instala en la Fase 3, así que 'supervisorctl' EXISTE pero
#   su socket es sólo de root: PermissionError -> bench reintenta con sudo
#   -> sudo abre /dev/tty (no stdin) y espera la contraseña para siempre.
#   Cerrar stdin con /dev/null no lo evita: sudo no lee de stdin.
#
#   [S1] El socket de Supervisor se comparte con el usuario operativo, así
#        que 'supervisorctl status' funciona SIN sudo y bench nunca escala.
#   [S2] Red de seguridad: sudoers NOPASSWD para el usuario durante la
#        instalación, reducido al final a los comandos que Frappe necesita
#        en producción (supervisorctl, systemctl, service, nginx).
#   [S3] SUDO_ASKPASS=/bin/false + 'Defaults !requiretty': si algún sudo se
#        escapara, falla al instante en vez de bloquear.
#   [S4] El monitor detecta "[sudo] password for" en el log y lo explica.
#
#  CAMBIOS v10:
#   [Z1] Marca iZone y barra de progreso DESDE EL PRIMER PASO (22 pasos,
#        no sólo la fase de usuario).
#   [Z2] Las dependencias se instalan solas: sin preguntas y/n. Se listan
#        los paquetes y se informa de cada acción.
#   [Z3] La confirmación es la palabra LISTO. Cualquier otra cosa repite
#        las 7 preguntas; SALIR termina el programa.
#   [Z4] Verificación previa de red y de que las 5 ramas existan en GitHub
#        ANTES de invertir 20 minutos en la descarga.
#   [Z5] 'bench init' con tres intentos escalonados: uv -> pip clásico
#        (BENCH_DISABLE_UV=1) -> Python 3.12. Entre intentos se aparta el
#        directorio a medias, que es lo que bloquea los reintentos.
#
#  CAMBIOS v9 (causa verificada en el código de frappe-bench 5.31.0):
#   bench/commands/make.py, línea 105:
#       log(f"There was a problem while creating {path}", level=2)
#       if click.confirm("Do you want to rollback these changes?", abort=True):
#   Es decir: cuando 'bench init' FALLA, pregunta si deshacer los cambios y
#   se queda esperando una tecla. Con un pseudo-terminal y sin nadie que
#   responda, espera para siempre: 0% de CPU, sin hijos, sin escribir.
#   EL CUELGUE ERA EL SÍNTOMA; la causa es un fallo anterior cuyo mensaje
#   está más arriba en el log de la fase de usuario.
#
#   [A1] Con la entrada en /dev/null (v7) ese confirm recibe EOF y aborta,
#        así que ya no se cuelga; ahora además se DETECTA el rastro del
#        prompt en el log y se extrae el error real que lo provocó.
#   [A2] TERM=dumb y NO_COLOR: salida plana, sin secuencias de control.
#   [A3] Reintento automático con BENCH_DISABLE_UV=1 (variable real de
#        bench 5.31: uv está activo POR DEFECTO, no hay ningún flag --uv).
#   [A4] Comprobación previa de wheels para la versión de Python elegida,
#        con opción de cambiarla antes de empezar.
#
#  CAMBIOS v8 ('bench init' parecía inmóvil durante media hora):
#   [D1] 'bench init' son en realidad tres tareas largas encadenadas (clonar
#        frappe, construir el entorno Python, instalar dependencias JS). Se
#        mostraba como UNA línea quieta: imposible saber si avanzaba. Ahora
#        el paso en curso muestra en qué subtarea está, cuántos minutos lleva
#        y cuánto ha crecido el directorio.
#   [D2] Junto al paso activo se muestra la última línea real del log, así
#        se ve el trabajo concreto sin volcar miles de líneas en pantalla.
#   [D3] El resumen del log incluye el mismo detalle, para que el archivo
#        cuente la misma historia que la pantalla.
#
#  CAMBIOS v7 ('bench' al 0% de CPU, bloqueado para siempre):
#   [P1] CAUSA: al lanzarlo bajo 'screen' el proceso recibía un terminal
#        interactivo. Cualquier pregunta (git pidiendo credenciales, un
#        confirm de bench) se escribía al pty y NO al log: silencio total
#        con el proceso esperando una tecla eternamente. Ahora la entrada
#        es /dev/null: preguntar produce EOF y un error inmediato y visible.
#   [P2] Variables anti-prompt: GIT_TERMINAL_PROMPT=0, GIT_ASKPASS,
#        PIP_NO_INPUT, DEBIAN_FRONTEND, CI=1.
#   [P3] La salida se captura con 'script', así que si algún comando
#        escribe al terminal en vez de a stdout, TAMBIÉN queda en el log.
#   [P4] Interfaz nueva: barra de progreso y lista de verificación de lo
#        instalado. El detalle va al log; en pantalla sólo el avance.
#   [P5] Diagnóstico automático: si algo falla o se cuelga, el .tar.gz se
#        genera solo y se te indica la ruta.
#   [P6] Sin SSL/certbot y sin snapshots: despliegue local. Se registra el
#        sitio en /etc/hosts para poder abrirlo desde el propio servidor.
#   [P7] El detector de atasco distingue "0% de CPU" (bloqueado esperando
#        entrada) de "con CPU pero sin escribir" (trabajando).
#
#  CAMBIOS v6 (el 'yarn install' parecía colgado):
#   [V1] Se ELIMINA '--verbose' de 'bench init'. Hacía que yarn imprimiera
#        una línea por cada uno de los ~60.000 archivos copiados: cientos de
#        MB de log y, sobre todo, la propia instrumentación (pipe -> tee ->
#        disco -> espejo tail/sed) frenando la instalación que observaba.
#   [V2] El latido ya no dice solo "sin salida nueva": mide si frappe-bench
#        CRECE en disco. yarn copiando en silencio y un proceso congelado
#        producían exactamente el mismo mensaje, siendo opuestos.
#   [V3] Detección de la causa real de congelación en un CT: presión del
#        cgroup de memoria (memory.events), OOM killer, disco e inodos.
#   [V4] Si no hay NI salida NI crecimiento en disco durante 20 min, se
#        detiene con un diagnóstico concreto en vez de esperar al timeout.
#   [V5] Comprobación de recursos ANTES de bench init (RAM+swap y disco).
#
#  CAMBIOS v5 (el 'bench init' se quedaba pegado):
#   [S1] CAUSA: 'ClientAliveCountMax 0' + 'ClientAliveInterval 300' cierran la
#        sesión SSH a los 5 min SIN datos. 'bench init' pasa minutos callado
#        (git clone, uv venv, yarn install) => sshd mataba la sesión y con
#        ella el script, dejando frappe-bench a medias. Ahora CountMax=3.
#   [S2] Las Fases 3.2-6 se ejecutan DESACOPLADAS en una sesión 'screen'
#        (o setsid/nohup si no hay screen): si tu SSH se cae, la instalación
#        sigue. Al relanzar el script, se reengancha al proceso en curso.
#   [S3] Latido de progreso cada 20s con tiempo transcurrido, para distinguir
#        "trabajando en silencio" de "colgado".
#   [S4] Timeouts por paso (init 60m, get-app 30m, install-app 30m): si algo
#        se cuelga de verdad, falla con mensaje claro en vez de esperar horas.
#   [S5] frappe-bench incompleto de un intento anterior: se aparta a
#        frappe-bench.roto-<fecha> para que el reintento pueda avanzar.
#   [S6] 'bench init --skip-assets': los assets se compilan UNA vez al final
#        (menos RAM, menos tiempo, no se construye dos veces).
#   [S7] Nuevo modo '--diag': empaqueta todos los logs en un .tar.gz para
#        compartir cuando algo falle.
#   [S8] PYTHONUNBUFFERED=1: el log se escribe línea a línea y no en bloques.
#
#  CAMBIOS v4:
#   [F1] CAUSA RAÍZ del "Access denied" en la Fase 2: se elimina
#        'skip-name-resolve'. Con esa opción MariaDB deja de traducir
#        127.0.0.1 -> 'localhost', así que 'root'@'localhost' sólo sirve por
#        socket y TODA conexión TCP falla. Además habría roto el usuario que
#        crea 'bench new-site' (se crea como usuario@'localhost' y Frappe se
#        conecta por TCP): el sitio no habría podido leer su propia BD.
#   [F2] Se crean explícitamente 'root'@'127.0.0.1' y 'root'@'::1'.
#   [F3] Sondeo de 3 modos de conexión (socket+clave, TCP+clave, socket sin
#        clave) para que el script sea reanudable en cualquier estado.
#   [F4] La contraseña del usuario operativo AHORA SE PREGUNTA (7 preguntas).
#   [F5] Dependencias faltantes: se listan y se pide confirmación y/n antes
#        de instalarlas.
#   [F6] Usuario existente: no se recrea; se valida grupo sudo, home y shell.
#   [F7] Versionado del estado: al venir de una versión anterior, se
#        invalidan los pasos de MariaDB para reaplicar la corrección.
#   [F8] Inventario final de apps instaladas en el sitio.
#
#  CAMBIOS v3 (soporte Proxmox CT):
#   [P1] Detección de LXC/CT y de si es privilegiado o no privilegiado.
#   [P2] Zona horaria: timedatectl falla sin bus systemd; fallback a symlink.
#   [P3] Swap: NO se crea dentro del CT (lo gestiona el host). Instrucciones.
#   [P4] Locale UTF-8: las plantillas LXC vienen en POSIX y bench/Frappe
#        fallan al procesar caracteres no ASCII.
#   [P5] Paquetes que las plantillas LXC omiten (sudo, openssh-server, etc).
#   [P6] MariaDB: AIO nativo desactivado y LimitNOFILE acotado; sin esto el
#        servicio no arranca en muchos CT.
#   [P7] UFW/sysctl: no fallan el despliegue; el firewall va en Proxmox.
#   [P8] NODE_OPTIONS acotado para que 'bench build' no muera por OOM.
#   [P9] Verificación de systemd como PID 1 (el script depende de systemctl).
#
#  AJUSTES EN EL NODO PROXMOX (ejecutar en el HOST, no en el CT):
#     pct set <VMID> --memory 8192 --swap 4096   # 4GB+ o el build muere
#     pct set <VMID> --cores 4
#     pct set <VMID> --onboot 1
#     # Recomendado para que Redis no advierta por overcommit:
#     sysctl -w vm.overcommit_memory=1 && echo 'vm.overcommit_memory=1' >> /etc/sysctl.conf
#     # Un CT NO privilegiado es suficiente y más seguro para Frappe.
#
#  CAMBIOS v2 (auditoría de la v1):
#   [C1] gen_pass(): eliminado 'tr | head' (SIGPIPE => exit 141 con pipefail).
#   [C2] Logging activo desde la línea 1; los prompts van a /dev/tty.
#   [C3] MariaDB idempotente: detecta si root ya usa password antes de tocar SQL.
#   [C4] trim() en Bash puro: 'xargs' destruía comillas en la llave SSH.
#   [C5] Credenciales fuera del log; archivo 0600 en /root.
#   [C6] bench new-site: se sondean los flags con --help, sin reintentos ciegos.
#   [C7] Puntos de control (checkpoints): reanudable sin repetir trabajo.
#   [C8] wkhtmltopdf tolerante a fallos (el .deb jammy puede romperse en noble).
#   [C9] apt con espera de lock y reintentos.
#   [C10] Red de seguridad SSH: si el puerto nuevo no escucha, restaura acceso.
# =============================================================================

set -Eeuo pipefail

# -----------------------------------------------------------------------------
#  COSTURA DE PRUEBAS
#  En producción BC_PREFIX está VACÍO y todas las rutas son las reales.
#  El self-test define BC_PREFIX=/tmp/sandbox para ejecutar el script completo
#  sin tocar el sistema. Es el único artificio y no altera el comportamiento.
# -----------------------------------------------------------------------------
BC_PREFIX="${BC_PREFIX:-}"
ETC="${BC_PREFIX}/etc"
VARDIR="${BC_PREFIX}/var"
HOMEBASE="${BC_PREFIX}/home"
ROOTDIR="${BC_PREFIX}/root"
USRLOCALBIN="${BC_PREFIX}/usr/local/bin"
USRBIN="${BC_PREFIX}/usr/bin"
STATE_DIR="${VARDIR}/lib/bashcore"
LOG_FILE="${VARDIR}/log/bashcore-frappe16.log"

# -----------------------------------------------------------------------------
#  CONSTANTES
# -----------------------------------------------------------------------------
TIMEZONE="America/Managua"   # valor por defecto; la pregunta 7/11 lo cambia
# Una sola cadena de versión para TODO el script: cabecera, banner, --help y
# la línea de inicio del log. Antes había tres valores distintos conviviendo
# (v2.x en la cabecera, v1.0.0 en el banner) y era imposible saber, mirando
# una captura de pantalla, qué versión había corrido de verdad.
VERSION_SCRIPT="v16.0.16"
# ---------------------------------------------------------------------------
#  MATRIZ DE COMPATIBILIDAD (verificada contra los repositorios de Frappe)
#    campos: rama | python | node | mariadb | apps | SO compatibles
#  Las versiones de Python y Node NO son preferencia: salen de lo que cada
#  rama declara en su pyproject.toml y su package.json.
# ---------------------------------------------------------------------------
declare -A FV_RAMA=(   [16]="version-16" [15]="version-15" )
declare -A FV_PYTHON=( [16]="3.14"      [15]="3.11" )
declare -A FV_NODE=(   [16]="24"        [15]="20" )
declare -A FV_DB=(     [16]="mariadb-11.8.8" [15]="mariadb-11.8.8" )
declare -A FV_APPS=(   [16]="erpnext hrms lending wiki" [15]="erpnext hrms lending wiki" )
# 'wiki' no tiene rama version-15/16: en las dos va por master.
declare -A FV_WIKI=(   [16]="master" [15]="master" )
# Sistemas probados y sistemas tolerados (con aviso).
declare -A FV_SO_OK=(  [16]="ubuntu-24.04"
                       [15]="ubuntu-22.04 ubuntu-24.04" )
declare -A FV_SO_AVISO=( [16]="ubuntu-26.04 debian-13"
                         [15]="ubuntu-26.04 debian-12 debian-13" )

MARIADB_VERSION="mariadb-11.8.8"
NVM_VERSION="v0.39.7"
NODE_VERSION="24"
PYTHON_VERSION="3.14"
FRAPPE_BRANCH="version-16"
WKHTML_VERSION="0.12.6.1-2"
MIN_RAM_MB=3800
# Tope de la pregunta 4/11: evita que un pegado accidental entre en bucle.
MAX_LLAVES_SSH=8
SWAP_SIZE="4G"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'
BLUE='\033[0;36m';  BOLD='\033[1m';   NC='\033[0m'

# -----------------------------------------------------------------------------
#  CANAL DIRECTO A LA TERMINAL  [C2]
#  Todo el stdout/stderr va al log vía tee, pero los prompts de 'read' (que no
#  terminan en newline) se quedarían en el buffer de la tubería. El descriptor 3
#  escribe siempre directo a la terminal.
# -----------------------------------------------------------------------------
# La prueba tiene que ser una APERTURA real: '[[ -w /dev/tty ]]' devuelve
# verdadero por los bits de permiso del nodo, pero el open() falla cuando el
# proceso no tiene terminal de control (cron, systemd, tubería, CI).
# ${#cadena} cuenta BYTES si el locale no es UTF-8, y los caracteres de marco
# (│ ╭ █) ocupan 3 bytes: sin esto la tarjeta se descuadra por completo.
if locale -a 2>/dev/null | grep -qiE '^C\.utf-?8$'; then
  export LC_ALL=C.UTF-8 LANG=C.UTF-8
fi
if (exec 3>/dev/tty) 2>/dev/null; then exec 3>/dev/tty; HAVE_TTY=1; else exec 3>&1; HAVE_TTY=0; fi

# Si el locale no es UTF-8, ${#cadena} cuenta BYTES y los caracteres de marco
# (│ ╭ █) ocupan 3: la tarjeta se descuadraría. En ese caso se usa un juego
# ASCII donde byte y carácter coinciden siempre.
if [[ "${LC_ALL:-${LANG:-}}" == *[Uu][Tt][Ff]* ]]; then
  BX_TL="╭"; BX_TR="╮"; BX_BL="╰"; BX_BR="╯"; BX_H="─"; BX_V="│"
  BX_FULL="█"; BX_EMPTY="░"
else
  BX_TL="+"; BX_TR="+"; BX_BL="+"; BX_BR="+"; BX_H="-"; BX_V="|"
  BX_FULL="#"; BX_EMPTY="."
fi
say() { printf "%b" "$*" >&3; }

# ---------------------------------------------------------------------------
#  Fuente de bloque para el banner de la empresa: mismo lenguaje visual que
#  el logotipo de iZone. Cada carácter son 5 filas; '#' se pinta con bloque.
# ---------------------------------------------------------------------------
declare -A FONT_BLOQUE=(
  ["A"]=" ##  |#  # |#### |#  # |#  # "
  ["B"]="###  |#  # |###  |#  # |###  "
  ["C"]=" ### |#    |#    |#    | ### "
  ["D"]="###  |#  # |#  # |#  # |###  "
  ["E"]="#### |#    |###  |#    |#### "
  ["F"]="#### |#    |###  |#    |#    "
  ["G"]=" ### |#    |# ## |#  # | ### "
  ["H"]="#  # |#  # |#### |#  # |#  # "
  ["I"]="#####|  #  |  #  |  #  |#####"
  ["J"]="  ###|   # |   # |#  # | ##  "
  ["K"]="#  # |# #  |##   |# #  |#  # "
  ["L"]="#    |#    |#    |#    |#### "
  ["M"]="#   #|## ##|# # #|#   #|#   #"
  ["N"]="#   #|##  #|# # #|#  ##|#   #"
  ["O"]=" ### |#   #|#   #|#   #| ### "
  ["P"]="###  |#  # |###  |#    |#    "
  ["Q"]=" ### |#   #|# # #|#  # | ## #"
  ["R"]="###  |#  # |###  |# #  |#  # "
  ["S"]=" ####|#    | ### |    #|#### "
  ["T"]="#####|  #  |  #  |  #  |  #  "
  ["U"]="#   #|#   #|#   #|#   #| ### "
  ["V"]="#   #|#   #|#   #| # # |  #  "
  ["W"]="#   #|#   #|# # #|## ##|#   #"
  ["X"]="#   #| # # |  #  | # # |#   #"
  ["Y"]="#   #| # # |  #  |  #  |  #  "
  ["Z"]="#####|   # |  #  | #   |#####"
  ["0"]=" ### |#  ##|# # #|##  #| ### "
  ["1"]="  #  | ##  |  #  |  #  | ### "
  ["2"]=" ### |#   #|   # |  #  |#####"
  ["3"]="#### |    #| ### |    #|#### "
  ["4"]="#  # |#  # |#####|   # |   # "
  ["5"]="#####|#    |#### |    #|#### "
  ["6"]=" ### |#    |#### |#   #| ### "
  ["7"]="#####|   # |  #  | #   | #   "
  ["8"]=" ### |#   #| ### |#   #| ### "
  ["9"]=" ### |#   #| ####|    #| ### "
  [" "]="   |   |   |   |   "
  ["-"]="     |     |#### |     |     "
  ["."]="   |   |   |   | # "
)

_glifo() { printf '%s' "${FONT_BLOQUE[$1]:-${FONT_BLOQUE[' ']}}"; }

# ---------------------------------------------------------------------------
#  BANNER DEL CLIENTE  [v16.0.10]
#  Misma fuente que banner_izone (ANSI Shadow, 6 filas) y mismo esquema: la
#  primera letra en cian y, debajo, el nombre espaciado como "E N T E R P R
#  I S E". Si el nombre no cabe en BANNER_MAX columnas se usan sus siglas:
#  "Astro Industrial Park S.A" -> AIP. Sólo se abrevia el banner; el nombre
#  se guarda y se muestra completo en todo lo demás.
# ---------------------------------------------------------------------------
BANNER_MAX=76
declare -A FONT_SOMBRA=(
  ["A"]=" █████╗ |██╔══██╗|███████║|██╔══██║|██║  ██║|╚═╝  ╚═╝"
  ["B"]="██████╗ |██╔══██╗|██████╔╝|██╔══██╗|██████╔╝|╚═════╝ "
  ["C"]=" ██████╗|██╔════╝|██║     |██║     |╚██████╗| ╚═════╝"
  ["D"]="██████╗ |██╔══██╗|██║  ██║|██║  ██║|██████╔╝|╚═════╝ "
  ["E"]="███████╗|██╔════╝|█████╗  |██╔══╝  |███████╗|╚══════╝"
  ["F"]="███████╗|██╔════╝|█████╗  |██╔══╝  |██║     |╚═╝     "
  ["G"]=" ██████╗ |██╔════╝ |██║  ███╗|██║   ██║|╚██████╔╝| ╚═════╝ "
  ["H"]="██╗  ██╗|██║  ██║|███████║|██╔══██║|██║  ██║|╚═╝  ╚═╝"
  ["I"]="██╗|██║|██║|██║|██║|╚═╝"
  ["J"]="     ██╗|     ██║|     ██║|██   ██║|╚█████╔╝| ╚════╝ "
  ["K"]="██╗  ██╗|██║ ██╔╝|█████╔╝ |██╔═██╗ |██║  ██╗|╚═╝  ╚═╝"
  ["L"]="██╗     |██║     |██║     |██║     |███████╗|╚══════╝"
  ["M"]="███╗   ███╗|████╗ ████║|██╔████╔██║|██║╚██╔╝██║|██║ ╚═╝ ██║|╚═╝     ╚═╝"
  ["N"]="███╗   ██╗|████╗  ██║|██╔██╗ ██║|██║╚██╗██║|██║ ╚████║|╚═╝  ╚═══╝"
  ["O"]=" ██████╗ |██╔═══██╗|██║   ██║|██║   ██║|╚██████╔╝| ╚═════╝ "
  ["P"]="██████╗ |██╔══██╗|██████╔╝|██╔═══╝ |██║     |╚═╝     "
  ["Q"]=" ██████╗ |██╔═══██╗|██║   ██║|██║▄▄ ██║|╚██████╔╝| ╚══▀▀═╝ "
  ["R"]="██████╗ |██╔══██╗|██████╔╝|██╔══██╗|██║  ██║|╚═╝  ╚═╝"
  ["S"]="███████╗|██╔════╝|███████╗|╚════██║|███████║|╚══════╝"
  ["T"]="████████╗|╚══██╔══╝|   ██║   |   ██║   |   ██║   |   ╚═╝   "
  ["U"]="██╗   ██╗|██║   ██║|██║   ██║|██║   ██║|╚██████╔╝| ╚═════╝ "
  ["V"]="██╗   ██╗|██║   ██║|██║   ██║|╚██╗ ██╔╝| ╚████╔╝ |  ╚═══╝  "
  ["W"]="██╗    ██╗|██║    ██║|██║ █╗ ██║|██║███╗██║|╚███╔███╔╝| ╚══╝╚══╝ "
  ["X"]="██╗  ██╗|╚██╗██╔╝| ╚███╔╝ | ██╔██╗ |██╔╝ ██╗|╚═╝  ╚═╝"
  ["Y"]="██╗   ██╗|╚██╗ ██╔╝| ╚████╔╝ |  ╚██╔╝  |   ██║   |   ╚═╝   "
  ["Z"]="███████╗|╚══███╔╝|  ███╔╝ | ███╔╝  |███████╗|╚══════╝"
  ["0"]=" ██████╗ |██╔═████╗|██║██╔██║|████╔╝██║|╚██████╔╝| ╚═════╝ "
  ["1"]=" ██╗|███║|╚██║| ██║| ██║| ╚═╝"
  ["2"]="██████╗ |╚════██╗| █████╔╝|██╔═══╝ |███████╗|╚══════╝"
  ["3"]="██████╗ |╚════██╗| █████╔╝| ╚═══██╗|██████╔╝|╚═════╝ "
  ["4"]="██╗  ██╗|██║  ██║|███████║|╚════██║|     ██║|     ╚═╝"
  ["5"]="███████╗|██╔════╝|███████╗|╚════██║|███████║|╚══════╝"
  ["6"]=" ██████╗ |██╔════╝ |███████╗ |██╔═══██╗|╚██████╔╝| ╚═════╝ "
  ["7"]="███████╗|╚════██║|    ██╔╝|   ██╔╝ |   ██║  |   ╚═╝  "
  ["8"]=" █████╗ |██╔══██╗|╚█████╔╝|██╔══██╗|╚█████╔╝| ╚════╝ "
  ["9"]=" █████╗ |██╔══██╗|╚██████║| ╚═══██║| █████╔╝| ╚════╝ "
  [" "]="   |   |   |   |   |   "
  ["-"]="      |      |█████╗|╚════╝|      |      "
  ["."]="   |   |   |   |██╗|╚═╝"
  ["&"]="   ██╗   |   ██║   |████████╗|██╔═██╔═╝|██████║  |╚═════╝  "
)

# Mayúsculas sin acentos: la fuente sólo tiene A-Z, 0-9 y '- . &'.
_rotulo_normal() {
  local n="${1^^}"
  n="${n//[ÁÀÄÂáàäâ]/A}"; n="${n//[ÉÈËÊéèëê]/E}"; n="${n//[ÍÌÏÎíìïî]/I}"
  n="${n//[ÓÒÖÔóòöô]/O}"; n="${n//[ÚÙÜÛúùüû]/U}"; n="${n//[Ññ]/N}"; n="${n//[Çç]/C}"
  printf '%s' "$n"
}

# El nombre tal como se pintaría: sin acentos, sin caracteres que la fuente
# no tiene y con un solo espacio entre palabras.
_rotulo_limpio() {
  local n
  local -a p=()
  n="$(_rotulo_normal "$1")"; n="${n//[^A-Z0-9&. -]/ }"
  read -r -a p <<< "$n"
  printf '%s' "${p[*]:-}"
}

# Columnas que ocupa un texto en FONT_SOMBRA.
_sombra_ancho() {
  local t="$1" i g w=0
  for (( i=0; i<${#t}; i++ )); do
    g="${FONT_SOMBRA[${t:i:1}]:-${FONT_SOMBRA[' ']}}"; g="${g%%|*}"
    w=$(( w + ${#g} ))
  done
  printf '%s' "$w"
}

# Siglas: la inicial de cada palabra, sin forma jurídica ni conectores.
empresa_siglas() {
  local n w s=""
  n="$(_rotulo_normal "$1")"; n="${n//./}"; n="${n//[^A-Z0-9]/ }"
  for w in $n; do
    case "$w" in
      SA|SAS|SAC|SL|SRL|SPA|LTDA|LTD|INC|LLC|CORP|CIA|CV|RL|SC|SCL|SDERL) continue ;;
      DE|DEL|LA|LAS|LOS|EL|Y|E|THE|OF|AND) continue ;;
    esac
    s+="${w:0:1}"
  done
  printf '%s' "$s"
}

# Lo que se pinta en grande: el nombre si cabe; si no, sus siglas; y si es
# una sola palabra, lo que quepa de ella.
empresa_rotulo() {
  local n s
  n="$(_rotulo_limpio "$1")"
  if (( $(_sombra_ancho "$n") <= BANNER_MAX )); then
    printf '%s' "$n"; return 0
  fi
  s="$(empresa_siglas "$1")"
  if (( ${#s} < 2 )); then s="${n%% *}"; fi
  while (( ${#s} > 1 && $(_sombra_ancho "$s") > BANNER_MAX )); do
    s="${s:0:${#s}-1}"
  done
  printf '%s' "$s"
}

# Subtítulo con el nombre completo, sólo cuando el banner lo abrevia. Va
# espaciado como el de iZone si cabe; si no, tal cual.
empresa_subtitulo() {
  local nombre="${1^^}" rot="$2" i sub=""
  [[ "$rot" != "$(_rotulo_limpio "$1")" ]] || return 0
  for (( i=0; i<${#nombre}; i++ )); do sub+="${nombre:i:1} "; done
  sub="${sub% }"
  (( ${#sub} > BANNER_MAX )) && sub="$nombre"
  (( ${#sub} > BANNER_MAX )) && sub="${sub:0:BANNER_MAX-1}…"
  printf '%s' "$sub"
}

# Igual que banner_empresa pero en texto plano, para archivos como
# /etc/issue.net donde los códigos de color no siempre se interpretan.
banner_empresa_texto() {
  local nombre i c fila glifo trozo sub
  nombre="$(empresa_rotulo "${1:-}")"
  for fila in 1 2 3 4 5; do
    trozo=""
    for (( i=0; i<${#nombre}; i++ )); do
      c="${nombre:i:1}"
      glifo="$(_glifo "$c")"
      trozo+="$(printf '%s' "$glifo" | cut -d'|' -f"$fila")"
      trozo+=" "
    done
    printf '  %s\n' "${trozo//#/#}"
  done
  sub="$(empresa_subtitulo "${1:-}" "$nombre")"
  [[ -n "$sub" ]] && printf '\n  %s\n' "$sub"
  return 0
}

# Banner de la empresa con la misma fuente y colores que banner_izone.
banner_empresa() {
  local rot sub i f g ancho pad
  local -a filas=("" "" "" "" "" "") partes=()
  rot="$(empresa_rotulo "${1:-}")"
  for (( i=0; i<${#rot}; i++ )); do
    g="${FONT_SOMBRA[${rot:i:1}]:-${FONT_SOMBRA[' ']}}"
    IFS='|' read -r -a partes <<< "$g"
    for f in 0 1 2 3 4 5; do
      if (( i == 0 )); then
        filas[f]+="\033[0;36m\033[1m${partes[f]}\033[0m"
      else
        filas[f]+="${partes[f]}"
      fi
    done
  done
  say "\n"
  for f in 0 1 2 3 4 5; do printf '  %b\n' "${filas[f]}" >&3; done
  sub="$(empresa_subtitulo "${1:-}" "$rot")"
  if [[ -n "$sub" ]]; then
    ancho="$(_sombra_ancho "$rot")"
    pad=$(( (ancho - ${#sub}) / 2 )); (( pad < 0 )) && pad=0
    printf '  %*s\033[1m%s\033[0m\n' "$pad" "" "$sub" >&3
  fi
  return 0
}

# Pregunta sí/no. El prompt sale por la terminal (fd 3) y la respuesta se lee
# de stdin, para que también funcione alimentando el script con un heredoc.
ask_yn() {
  local prompt="$1" def="${2:-n}" resp tries=0
  sleep 0.3   # deja que 'tee' vacíe su buffer: si no, la pregunta se adelanta
              # a los mensajes que la justifican y confunde al operador.
  while :; do
    if [[ "$def" == "y" ]]; then say "  ${prompt} [Y/n]: "; else say "  ${prompt} [y/N]: "; fi
    if ! read -r resp; then resp="$def"; fi   # EOF => valor por defecto
    resp="$(printf '%s' "${resp}" | tr '[:upper:]' '[:lower:]')"
    [[ -z "$resp" ]] && resp="$def"
    case "$resp" in
      y|yes|s|si|sí) return 0 ;;
      n|no)          return 1 ;;
      *)
        tries=$((${tries:-0}+1))
        if (( tries >= 5 )); then
          say "  Demasiadas respuestas inválidas; asumo '${def}'.\n"
          [[ "$def" == "y" ]] && return 0 || return 1
        fi
        say "  Responde 'y' (sí) o 'n' (no).\n" ;;
    esac
  done
}

phase() { echo -e "\n${BLUE}${BOLD}==============================================================${NC}"
          echo -e "${BLUE}${BOLD} $* ${NC}"
          echo -e "${BLUE}${BOLD}==============================================================${NC}"; }
ok()    { echo -e "  ${GREEN}[ OK ]${NC} $*"; }
info()  { echo -e "  ${BLUE}[INFO]${NC} $*"; }
# warn y fail salen al log Y a la pantalla: un problema nunca queda oculto.
warn()  { echo -e "  ${YELLOW}[WARN]${NC} $*"; printf '\033[2K  \033[1;33m[WARN]\033[0m %b\n' "$*" >&3; CARD_LINES=0; }
fail()  { echo -e "  ${RED}[FAIL]${NC} $*";  printf '\033[2K  \033[0;31m[FAIL]\033[0m %b\n' "$*" >&3; CARD_LINES=0; }
skip()  { echo -e "  ${YELLOW}[SKIP]${NC} $* ${YELLOW}(ya completado)${NC}"; }

# ---------------------------------------------------------------------------
#  NODE PARA SUPERVISOR  [v16.0.7]
#  Supervisor ejecuta 'bench socketio' como el usuario operativo pero SIN
#  shell de login: no lee .bashrc, así que nvm nunca se carga y 'node' no
#  está en el PATH. Por eso hacen falta enlaces globales.
#  Este resolutor no depende de ningún archivo temporal: si el rastro que
#  dejó la fase de usuario ya no está, pregunta por node de otras tres
#  formas antes de rendirse.
# ---------------------------------------------------------------------------
resolver_node() {   # imprime la ruta absoluta de node, o nada
  local u="${1:-${NEW_USER:-}}" home="${2:-${USER_HOME:-}}" n=""
  # 1. El rastro de la fase de usuario, si sigue ahí.
  if [[ -s "${home}/.bashcore_node_path" ]]; then
    n="$(head -1 "${home}/.bashcore_node_path" 2>/dev/null)"
    [[ -x "$n" ]] && { printf '%s' "$n"; return 0; }
  fi
  # 2. Preguntárselo a un shell de LOGIN del usuario: ahí sí se carga nvm.
  if [[ -n "$u" ]]; then
    n="$(su - "$u" -c 'command -v node' 2>/dev/null | tr -d '\r\n')"
    [[ -x "$n" ]] && { printf '%s' "$n"; return 0; }
  fi
  # 3. Rebuscar en las versiones instaladas por nvm y quedarnos con la última.
  if [[ -n "$home" && -d "${home}/.nvm/versions/node" ]]; then
    n="$(find "${home}/.nvm/versions/node" -maxdepth 3 -type f -name node -perm -u+x 2>/dev/null | sort -V | tail -1)"
    [[ -x "$n" ]] && { printf '%s' "$n"; return 0; }
  fi
  # 4. Un node del sistema, si alguien lo instaló por apt o nodesource.
  n="$(command -v node 2>/dev/null)"
  [[ -x "$n" ]] && { printf '%s' "$n"; return 0; }
  return 1
}

# Crea (o repara) los enlaces globales. Idempotente.
enlazar_node() {
  local n d
  n="$(resolver_node "${1:-${NEW_USER:-}}" "${2:-${USER_HOME:-}}")" || return 1
  d="$(dirname "$n")"
  mkdir -p "${USRBIN}" "${USRLOCALBIN}" 2>/dev/null
  ln -sf "$n" "${USRBIN}/node"
  ln -sf "$n" "${USRLOCALBIN}/node"
  [[ -x "${d}/npm"  ]] && ln -sf "${d}/npm"  "${USRLOCALBIN}/npm"
  [[ -x "${d}/yarn" ]] && ln -sf "${d}/yarn" "${USRLOCALBIN}/yarn"
  printf '%s' "$n"
  return 0
}

# ---------------------------------------------------------------------------
#  ENTRECOMILLADO DE SECRETOS  [v16.0.6]
#  Las contraseñas las escribe una persona y pueden traer cualquier símbolo.
#  El script las mueve por dos caminos que NO son a prueba de comillas:
#  un archivo .env que la fase de usuario hace 'source', y un archivo .sql.
#  Estas dos funciones son las que permiten aceptar cualquier carácter.
# ---------------------------------------------------------------------------

# Valor listo para un archivo que se va a 'source' en un shell POSIX.
# La comilla simple se cierra, se escapa una suelta y se reabre:  '\''
# Es el único entrecomillado que no interpreta NADA de lo que envuelve.
sh_quote() {
  local s="$1" q="'"
  s="${s//$q/$q\\$q$q}"
  printf '%s%s%s' "$q" "$s" "$q"
}

# Valor listo para una cadena literal de SQL, CON sus comillas.
# El orden importa: primero los backslashes (si no, se escaparían también los
# que introduce el segundo paso) y después las comillas simples.
sql_quote() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\'/\\\'}"
  printf "'%s'" "$s"
}

# ---------------------------------------------------------------------------
#  NOMBRES DE APLICACIÓN
#  '${a^}' producía "Erpnext" y "Hrms". Son marcas: se escriben como se
#  escriben, y aparecen en el menú, en la barra de progreso y en el resumen.
# ---------------------------------------------------------------------------
app_nombre() {
  case "$1" in
    erpnext) printf 'ERPNext' ;;
    hrms)    printf 'HRMS' ;;
    lending) printf 'Lending' ;;
    wiki)    printf 'Wiki' ;;
    *)       printf '%s' "${1^}" ;;
  esac
}
# "erpnext hrms wiki" -> "ERPNext, HRMS, Wiki"
apps_bonitas() {
  local a out=""
  for a in $1; do out+="$(app_nombre "$a"), "; done
  printf '%s' "${out%, }"
}

# ---------------------------------------------------------------------------
#  PANTALLA DEL ASISTENTE
#  Cada pregunta ocupa la pantalla entera. Antes se acumulaban las diez, más
#  los dos menús y la matriz de compatibilidad, y al llegar al resumen no se
#  veía nada de lo que se había contestado.
#  La limpieza sólo se emite si hay terminal de verdad: en un log o en una
#  tubería las secuencias de control serían basura ilegible.
# ---------------------------------------------------------------------------
limpiar_pantalla() {
  (( ${HAVE_TTY:-0} == 1 )) && printf '\033[2J\033[3J\033[H' >&3
  return 0
}
banner_izone() {
  say "
\033[0;36m\033[1m  ██╗\033[0m███████╗ ██████╗ ███╗   ██╗███████╗
\033[0;36m\033[1m  ██║\033[0m╚══███╔╝██╔═══██╗████╗  ██║██╔════╝
\033[0;36m\033[1m  ██║\033[0m  ███╔╝ ██║   ██║██╔██╗ ██║█████╗
\033[0;36m\033[1m  ██║\033[0m ███╔╝  ██║   ██║██║╚██╗██║██╔══╝
\033[0;36m\033[1m  ██║\033[0m███████╗╚██████╔╝██║ ╚████║███████╗
\033[0;36m\033[1m  ╚═╝\033[0m╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝
\033[1m       E N T E R P R I S E\033[0m
"
  return 0
}

pantalla() {
  local titulo="${1:-}"
  limpiar_pantalla
  if [[ -n "${EMPRESA:-}" ]]; then
    banner_empresa "$EMPRESA"
  else
    banner_izone
  fi
  say "  ${BLUE}${BOLD}iZone Enterprise${NC}  ·  ${VERSION_SCRIPT}"
  [[ -n "${FRAPPE_VER:-}" ]] && say "  ·  Frappe ${FRAPPE_VER}"
  say "  ·  $(so_actual)\n"
  [[ -n "$titulo" ]] && say "  ${BOLD}${titulo}${NC}\n"
  say "\n"
  return 0
}

# ---------------------------------------------------------------------------
#  TABLA DE RESUMEN
#  Dos columnas de ancho fijo. Se mide en CARACTERES, no en bytes: el locale
#  ya se fuerza a UTF-8 más arriba, así que los acentos y los caracteres de
#  marco no descuadran el borde derecho.
# ---------------------------------------------------------------------------
TBL_W=68
TBL_K=20
tabla_borde() {
  local izq="$1" der="$2" i linea=""
  for ((i=0; i<TBL_W-2; i++)); do linea+="$BX_H"; done
  printf '  \033[0;36m%s%s%s\033[0m\n' "$izq" "$linea" "$der" >&3
}
tabla_abre()  { tabla_borde "$BX_TL" "$BX_TR"; }
tabla_cierra(){ tabla_borde "$BX_BL" "$BX_BR"; }
tabla_sep() {
  local i linea="" izq="+" der="+"
  [[ "$BX_V" == "│" ]] && { izq="├"; der="┤"; }
  for ((i=0; i<TBL_W-2; i++)); do linea+="$BX_H"; done
  printf '  \033[0;36m%s%s%s\033[0m\n' "$izq" "$linea" "$der" >&3
}
tabla_titulo() {
  local t="$1" ancho pad
  ancho=$(( TBL_W - 4 ))
  (( ${#t} > ancho )) && t="${t:0:ancho}"
  pad=$(( ancho - ${#t} ))
  printf '  \033[0;36m%s\033[0m \033[1m%s\033[0m%*s \033[0;36m%s\033[0m\n' \
         "$BX_V" "$t" "$pad" "" "$BX_V" >&3
}
tabla_fila() {
  # El relleno se calcula con ${#cadena} (CARACTERES) y se emite aparte. Con
  # '%-20s' printf cuenta BYTES: "Autenticación" ocupa 13 caracteres pero 14
  # bytes, y esa fila salía desplazada un espacio respecto a las demás.
  local k="$1" v="$2" ancho libre padk padv
  ancho=$(( TBL_W - 4 ))
  libre=$(( ancho - TBL_K - 1 ))
  (( ${#k} > TBL_K ))  && k="${k:0:TBL_K}"
  (( ${#v} > libre ))  && v="${v:0:libre-3}..."
  padk=$(( TBL_K - ${#k} ));  (( padk < 0 )) && padk=0
  padv=$(( libre - ${#v} ));  (( padv < 0 )) && padv=0
  printf '  \033[0;36m%s\033[0m \033[2m%s%*s\033[0m %s%*s \033[0;36m%s\033[0m\n' \
         "$BX_V" "$k" "$padk" "" "$v" "$padv" "" "$BX_V" >&3
}

# [V2][V3] Evidencia objetiva de avance. El log en silencio NO significa nada:
# yarn copia decenas de miles de archivos sin imprimir. Lo que sí demuestra
# progreso es que el árbol de frappe-bench crezca en disco.
# 'du' devuelve error si un archivo desaparece mientras recorre el árbol, y
# eso ocurre CONSTANTEMENTE durante 'yarn install'. Con pipefail activo, esa
# tubería mataría al monitor mediante el trap ERR. Nunca puede fallar.
bench_size_mb() {
  local out=""
  out="$( { du -sm "${BENCH_DIR:-/nonexistent}" 2>/dev/null || true; } | { awk '{print $1+0; exit}' || true; } )"
  [[ "$out" =~ ^[0-9]+$ ]] || out=0
  printf '%s' "$out"
}

# Causas reales de congelación dentro de un contenedor, en orden de frecuencia.
pressure_report() {
  local avail swap ooms high maxe ipct dgb
  avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo 2>/dev/null)
  swap=$(awk '/SwapTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null)
  echo "        memoria disponible: ${avail:-?}MB | swap: ${swap:-?}MB"

  # cgroup v2: prueba objetiva de estrangulamiento por límite de memoria.
  if [[ -r /sys/fs/cgroup/memory.events ]]; then
    high=$(awk '/^high /{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null)
    maxe=$(awk '/^max /{print $2}'  /sys/fs/cgroup/memory.events 2>/dev/null)
    echo "        cgroup memoria: estrangulado ${high:-0} veces, tope alcanzado ${maxe:-0} veces"
  fi

  ooms=$( { dmesg 2>/dev/null || journalctl -k --no-pager 2>/dev/null; } | grep -ci 'killed process' )
  (( ${ooms:-0} > 0 )) && echo "        OOM killer: ${ooms} proceso(s) eliminados por falta de memoria"

  dgb=$(df -BG --output=avail "${BENCH_DIR:-/}" 2>/dev/null | tail -1 | tr -dc '0-9')
  ipct=$(df -i --output=ipcent "${BENCH_DIR:-/}" 2>/dev/null | tail -1 | tr -dc '0-9')
  echo "        disco libre: ${dgb:-?}GB | inodos usados: ${ipct:-?}%"

  # Los tres procesos que más CPU consumen del usuario: si están al 0%, no trabaja.
  ps -u "${NEW_USER:-root}" -o pcpu,rss,etime,comm --sort=-pcpu --no-headers 2>/dev/null \
    | sed -n '1,3p' | sed 's/^/        proc: /'
}

# [P4] Catálogo de pasos. El orden es el de ejecución y los identificadores
# deben coincidir con los que emite la fase de usuario.
# Los pasos se construyen según las aplicaciones que existan para la versión
# elegida (FV_APPS), así que ni el número de pasos ni los pesos pueden estar
# escritos a mano.
PASOS_ID=(); PASOS_LABEL=(); PASOS_PESO=(); PASOS_SEGS=()

construir_pasos() {
  local apps="${APPS_DISPONIBLES:-erpnext hrms lending wiki}" a
  PASOS_ID=();  PASOS_LABEL=();  PASOS_PESO=();  PASOS_SEGS=()
  _paso() { PASOS_ID+=("$1"); PASOS_LABEL+=("$2"); PASOS_PESO+=("$3"); PASOS_SEGS+=("$4"); }

  _paso dep     "Dependencias del sistema"        3 120
  _paso ssh     "Hardening SSH + usuario"         2  60
  _paso db      "MariaDB y base de datos"         5 180
  _paso runtime "Entorno de ejecución"            5 240
  _paso node    "Node ${NODE_VERSION} + Yarn"     4 180
  _paso bench   "frappe-bench (pipx)"             3  90
  _paso uv      "Python ${PYTHON_VERSION} (uv)"   3 120
  _paso init    "bench init: núcleo de Frappe"   20 1500
  for a in $apps; do
    _paso "get_${a}"  "Descarga $(app_nombre "$a")"  3 180
  done
  _paso site    "Creación del sitio"              4 300
  for a in $apps; do
    _paso "inst_${a}" "Instala $(app_nombre "$a")"   5 300
  done
  _paso migrate "Migraciones"                     3 180
  _paso build   "Compilación de assets"           8 600
  _paso configs "Configs Nginx/Supervisor"        1  30
  _paso prod    "Pase a producción"               4 240
  _paso web     "Nginx + Supervisor"              2  60
  if [[ "${HTTPS_MODO:-http}" != "http" ]]; then   # [H1]
    _paso https "Certificado HTTPS"               1  60
  fi

  # Los pesos deben sumar 100 para que la barra llegue justo al 100%.
  local total=0 i
  for i in "${PASOS_PESO[@]}"; do total=$(( total + i )); done
  if (( total != 100 && total > 0 )); then
    # Se ajusta proporcionalmente y el resto se acumula en 'bench init'.
    local acum=0 nuevo_peso
    for i in "${!PASOS_PESO[@]}"; do
      nuevo_peso=$(( PASOS_PESO[i] * 100 / total ))
      (( nuevo_peso < 1 )) && nuevo_peso=1
      PASOS_PESO[i]=$nuevo_peso
      acum=$(( acum + nuevo_peso ))
    done
    PASOS_PESO[7]=$(( PASOS_PESO[7] + 100 - acum ))
  fi
}

PROGRESS_FILE="${STATE_DIR}/progress"

# Lee TODO el archivo de progreso de una sola pasada, en Bash puro: sin
# subprocesos por paso y sin tuberías (una menos que pueda dar SIGPIPE).
declare -A ESTADO_PASO=()
declare -A INICIO_PASO=()
leer_progreso() {
  local id st _ts
  ESTADO_PASO=()
  [[ -r "$PROGRESS_FILE" ]] || return 0
  while IFS='|' read -r id st _ts; do
    if [[ -n "${id:-}" ]]; then
      ESTADO_PASO["$id"]="$st"                  # la última línea gana
      [[ "$st" == "RUN" ]] && INICIO_PASO["$id"]="${_ts:-0}"
    fi
  done < "$PROGRESS_FILE"
  return 0
}
estado_de() { printf '%s' "${ESTADO_PASO[$1]:-}"; }

# Porcentaje 0-100 ponderado, interpolando el paso en curso para que la barra
# nunca se quede quieta durante un paso largo como 'bench init'.
porcentaje_global() {
  set +e; trap - ERR
  local i st acum=0 ini ahora frac
  ahora="$(date +%s)"
  for i in "${!PASOS_ID[@]}"; do
    st="${ESTADO_PASO[${PASOS_ID[$i]}]:-}"
    case "$st" in
      OK|ERR|NA) acum=$(( acum + PASOS_PESO[i] )) ;;
      RUN)
        ini="${INICIO_PASO[${PASOS_ID[$i]}]:-0}"
        if (( ini > 0 )); then
          frac=$(( (ahora - ini) * 90 / PASOS_SEGS[i] ))
          (( frac > 90 )) && frac=90
          (( frac < 0 ))  && frac=0
          acum=$(( acum + PASOS_PESO[i] * frac / 100 ))
        fi ;;
    esac
  done
  (( acum > 100 )) && acum=100
  printf '%s' "$acum"
  return 0
}

# Minutos restantes estimados: lo que falta de los pasos pendientes más lo
# que quede del actual, según sus duraciones típicas.
eta_minutos() {
  set +e; trap - ERR
  local i st segs=0 ini ahora resta
  ahora="$(date +%s)"
  for i in "${!PASOS_ID[@]}"; do
    st="${ESTADO_PASO[${PASOS_ID[$i]}]:-}"
    case "$st" in
      OK|ERR|NA) ;;
      RUN)
        ini="${INICIO_PASO[${PASOS_ID[$i]}]:-0}"
        resta=$(( PASOS_SEGS[i] - (ahora - ini) ))
        (( resta < 30 )) && resta=30
        segs=$(( segs + resta )) ;;
      *) segs=$(( segs + PASOS_SEGS[i] )) ;;
    esac
  done
  printf '%s' $(( (segs + 59) / 60 ))
  return 0
}

# --- TARJETA DE PROGRESO ÚNICA ---------------------------------------------
# Una sola barra para todo el despliegue. El detalle línea por línea vive en
# el log; en pantalla sólo fase, descripción, porcentaje y tiempo restante.
# Identifica la subtarea en curso leyendo el final del log: es la diferencia
# entre "no sé si avanza" y "está instalando dependencias JS".
subtarea_actual() {
  set +e; trap - ERR
  local ultimas
  ultimas="$( { tail -n 60 "${UP_LOG:-/dev/null}" 2>/dev/null || true; } | { tr -d '\r' || true; } )"
  case "$ultimas" in
    *"Building assets"*|*"esbuild"*)            echo "compilando assets" ;;
    *"Copying"*|*"yarn install"*|*"Linking dependencies"*)
                                                echo "instalando dependencias JS (yarn)" ;;
    *"Fetching"*|*"Resolving packages"*)        echo "resolviendo paquetes JS" ;;
    *"Installing frappe"*|*"virtualenv"*|*"Creating virtual"*|*"Resolved "*)
                                                echo "construyendo el entorno Python" ;;
    *"Cloning"*|*"Getting frappe"*|*"remote:"*|*"Receiving objects"*)
                                                echo "clonando el repositorio" ;;
    *"Installing"*)                             echo "instalando paquetes" ;;
    *) echo "" ;;
  esac
  return 0
}

# Última línea con contenido del log, limpia y recortada. UNA pasada de awk:
# sin tuberías encadenadas que puedan fallar con el log vacío.
ultima_linea_log() {
  set +e; trap - ERR
  local l="" prog
  prog='{ gsub(/\r/,""); gsub(/\033\[[0-9;]*[a-zA-Z]/,""); if ($0 ~ /[^ \t]/) last=$0 } END { print last }'
  l="$(awk "$prog" "${UP_LOG:-/dev/null}" 2>/dev/null || true)"
  l="${l#"${l%%[![:space:]]*}"}"
  (( ${#l} > 52 )) && l="${l:0:49}..."
  printf '%s' "$l"
  return 0
}

# Lo que está haciendo AHORA una fase de root. La descripción de la tarjeta
# se alimentaba sólo del log de la fase de usuario, así que durante 'apt' o
# MariaDB decía "trabajando" y las acciones se colaban como avisos aparte.
ACTIVIDAD_FILE=""
actividad() {
  # Un texto vacío BORRA la actividad. Sin esto, el rótulo de una fase seguía
  # en pantalla durante la siguiente y contradecía al propio paso en curso.
  ACTIVIDAD_FILE="${STATE_DIR}/actividad"
  printf '%s' "$*" > "$ACTIVIDAD_FILE" 2>/dev/null || true
  return 0
}
actividad_actual() {
  local a=""
  [[ -r "${STATE_DIR}/actividad" ]] && a="$(cat "${STATE_DIR}/actividad" 2>/dev/null || true)"
  printf '%s' "$a"
  return 0
}

CARD_W=62
CARD_LINES=0

# Una fila de la tarjeta. Se pasa el texto PLANO (para medir) y el estilo
# ANSI aparte: así el relleno es exacto y el borde derecho nunca se desalinea.
_row() {
  local plain="$1" estilo="${2:-}" pad
  pad=$(( CARD_W - 4 - ${#plain} ))
  (( pad < 0 )) && { plain="${plain:0:CARD_W-7}..."; pad=0; }
  printf '\033[2K\033[0;36m  %s\033[0m %b%s\033[0m%*s \033[0;36m%s\033[0m\n' \
         "$BX_V" "$estilo" "$plain" "$pad" "" "$BX_V" >&3
}
_borde() {
  local izq="$1" der="$2" i
  local linea=""
  for ((i=0; i<CARD_W-2; i++)); do linea+="$BX_H"; done
  printf '\033[2K\033[0;36m  %s%s%s\033[0m\n' "$izq" "$linea" "$der" >&3
}

render_card() {
  set +e; trap - ERR
  leer_progreso
  local pct fase="" desc="" rest i st ancho llenos barra="" mins="${1:-0}"
  pct="$(porcentaje_global)"
  rest="$(eta_minutos)"
  for i in "${!PASOS_ID[@]}"; do
    st="${ESTADO_PASO[${PASOS_ID[$i]}]:-}"
    [[ "$st" == "RUN" ]] && fase="${PASOS_LABEL[$i]}"
  done
  if [[ -z "$fase" ]]; then
    if (( pct >= 100 )); then fase="Despliegue completado"; else fase="Preparando el entorno"; fi
  fi
  desc="$(subtarea_actual 2>/dev/null || true)"
  [[ -z "$desc" ]] && desc="$(actividad_actual 2>/dev/null || true)"
  [[ -z "$desc" ]] && desc="$(ultima_linea_log 2>/dev/null || true)"
  [[ -z "$desc" ]] && desc="trabajando"

  ancho=$(( CARD_W - 6 ))
  llenos=$(( pct * ancho / 100 ))
  for ((i=0; i<ancho; i++)); do
    if (( i < llenos )); then barra+="$BX_FULL"; else barra+="$BX_EMPTY"; fi
  done

  if (( HAVE_TTY == 1 && CARD_LINES > 0 )); then
    printf '\033[%dA' "$CARD_LINES" >&3
  fi
  CARD_LINES=0

  _borde "$BX_TL" "$BX_TR"
  # Fila 1: título a la izquierda, estimación a la derecha.
  local sep="·"; [[ "$BX_V" == "|" ]] && sep="-"
  local tit="Frappe ${FRAPPE_VER:-16} ${sep} ${fase}" der="~${rest} min" hueco
  hueco=$(( CARD_W - 4 - ${#tit} - ${#der} ))
  (( hueco < 1 )) && { tit="${tit:0:CARD_W-7-${#der}}"; hueco=1; }
  _row "${tit}$(printf '%*s' "$hueco" '')${der}" "\033[1m"
  _row "$desc" "\033[2m"
  _row "" ""
  _row "${pct}%$(printf '%*s' $(( ancho - ${#pct} - 5 )) '')100%" "\033[1m"
  _row "$barra" "\033[0;32m"
  _row "transcurrido: ${mins} min" "\033[2m"
  _borde "$BX_BL" "$BX_BR"

  # Cabecera y cierre se pintan alrededor: se reconstruye el bloque completo.
  CARD_LINES=8
  (( HAVE_TTY == 0 )) && CARD_LINES=0
  return 0
}

# Compatibilidad: el resto del script sigue llamando a estos nombres.
render_progreso() { render_card "$@"; }
barra_compacta()  { render_card 0; }

# [Z1] Publica el estado de un paso y muestra una barra compacta. La usan
# las fases que corren como root; la fase de usuario emite al mismo archivo.
avance() {
  local id="$1" est="$2"
  mkdir -p "$(dirname "$PROGRESS_FILE")" 2>/dev/null || true
  printf '%s|%s|%s\n' "$id" "$est" "$(date +%s)" >> "$PROGRESS_FILE" 2>/dev/null || true
  # No se pinta aquí: el latido repinta LA MISMA tarjeta. Si cada paso
  # dibujara la suya, aparecerían varias barras apiladas en pantalla.
  return 0
}


# Resumen de una línea para el LOG (sin códigos de control).
log_progreso() {
  local total=${#PASOS_ID[@]} hechos=0 i st actual=""
  leer_progreso
  for i in "${!PASOS_ID[@]}"; do
    st="$(estado_de "${PASOS_ID[$i]}")"
    [[ "$st" == "OK" ]] && hechos=$((hechos+1))
    [[ "$st" == "RUN" ]] && actual="${PASOS_LABEL[$i]}"
  done
  local sub; sub="$(subtarea_actual)"
  echo "  PROGRESO: ${hechos}/${total} pasos ($(( hechos * 100 / total ))%) | en curso: ${actual:-—}${sub:+ (${sub})} | ${1} min | árbol: $(bench_size_mb) MB"
}

# [A1] 'bench init' pregunta "Do you want to rollback these changes?" SÓLO
# cuando ya ha fallado (bench/commands/make.py:105). Ese prompt es el
# síntoma; el error de verdad está justo encima. Lo extraemos para no
# obligar a nadie a bucear en miles de líneas.
analizar_fallo() {
  local n
  # [S4] El prompt de sudo es inconfundible y no debería aparecer nunca.
  if grep -q "\[sudo\] password for" "$UP_LOG" 2>/dev/null; then
    fail ""
    fail "  >> Un comando pidió la contraseña de sudo y se quedó esperando."
    fail "     Ocurre en bench/utils/bench.py:340 cuando 'supervisorctl'"
    fail "     falla por permisos y bench reintenta con sudo."
    fail "     Arreglo inmediato, como root:"
    fail "       echo '${NEW_USER} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/99-bashcore-install"
    fail "       chmod 440 /etc/sudoers.d/99-bashcore-install"
    fail ""
  fi
  if grep -q "rollback these changes" "$UP_LOG" 2>/dev/null; then
    fail ""
    fail "  >> 'bench init' FALLÓ y pidió confirmación para deshacer los"
    fail "     cambios. El error real es el que aparece justo antes:"
    n="$(grep -n "rollback these changes" "$UP_LOG" 2>/dev/null | sed -n '1p' | cut -d: -f1)"
    if [[ -n "${n:-}" ]]; then
      local desde=$(( n > 30 ? n - 30 : 1 ))
      sed -n "${desde},${n}p" "$UP_LOG" 2>/dev/null | sed 's/^/        /' || true
    fi
    fail ""
  fi
  # Errores frecuentes con su explicación, buscados una sola vez.
  local txt
  txt="$(tail -n 400 "$UP_LOG" 2>/dev/null | tr -d '\r')"
  case "$txt" in
    *"No module named"*)        fail "  >> Falta un módulo de Python: revisa la versión elegida." ;;
    *"Could not find a version"*|*"no matching distribution"*|*"No solution found"*)
                                fail "  >> Una dependencia no existe para Python ${PYTHON_VERSION}." 
                                fail "     Prueba con:  --python-version 3.12" ;;
    *"error: command 'gcc'"*|*"Failed building wheel"*)
                                fail "  >> Falló una compilación C: falta un -dev o no hay wheel." ;;
    *"Permission denied"*)      fail "  >> Problema de permisos en el home del usuario." ;;
    *"Connection"*"refused"*|*"Temporary failure in name resolution"*)
                                fail "  >> Problema de red/DNS dentro del contenedor." ;;
    *"No space left"*)          fail "  >> Disco lleno." ;;
    *"Killed"*)                 fail "  >> Un proceso fue eliminado (probable OOM)." ;;
  esac
}


# -----------------------------------------------------------------------------
#  GENERADORES Y SANEADORES
# -----------------------------------------------------------------------------

# [C1] Generador de contraseñas SIN SIGPIPE.
# El bug de la v1: 'tr -dc ... < /dev/urandom | head -c 20'. head cierra la
# tubería al llegar a 20 bytes, tr muere con SIGPIPE (141), pipefail lo
# propaga y set -e mata el script. Aquí leemos un bloque finito con head
# ARRIBA (sustitución de proceso) y recortamos con expansión de Bash: no hay
# ningún consumidor que cierre la tubería antes de tiempo.
gen_pass() {
  local n="${1:-20}" out
  out="$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 4096 /dev/urandom))"
  if (( ${#out} < n )); then
    fail "Entropía insuficiente al generar la contraseña."
    return 1
  fi
  printf '%s' "${out:0:n}"
}

# [C4] Recorte de espacios en Bash puro. 'xargs' interpreta comillas y
# backslashes: con una llave SSH o un comentario con comillas, corrompía
# el valor o abortaba con "unmatched double quote".
trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"   # espacios a la izquierda
  s="${s%"${s##*[![:space:]]}"}"   # espacios a la derecha
  printf '%s' "$s"
}

# -----------------------------------------------------------------------------
#  PUNTOS DE CONTROL  [C7]
#  Cada paso deja una marca. Si el script muere (red, apt, OOM), al relanzarlo
#  salta lo ya hecho. Sin esto, un fallo en la Fase 7 costaba 40 minutos.
# -----------------------------------------------------------------------------
is_done()  { [[ -f "${STATE_DIR}/$1.done" ]]; }
mark_done(){ mkdir -p "$STATE_DIR"; date -Is > "${STATE_DIR}/$1.done"; }

# -----------------------------------------------------------------------------
#  APT ROBUSTO  [C9]
#  Espera el lock de dpkg (unattended-upgrades suele tenerlo al arrancar la VM)
#  y reintenta ante errores transitorios de red o de mirror.
# -----------------------------------------------------------------------------
wait_apt_lock() {
  local waited=0
  while fuser "${VARDIR}/lib/dpkg/lock-frontend" >/dev/null 2>&1 \
     || fuser "${VARDIR}/lib/apt/lists/lock" >/dev/null 2>&1; do
    (( waited == 0 )) && info "Esperando a que se libere el lock de apt..."
    sleep 5; waited=$((waited+5))
    if (( waited > 300 )); then
      fail "El lock de apt sigue tomado tras 5 minutos."
      return 1
    fi
  done
  (( waited > 0 )) && ok "Lock liberado tras ${waited}s."
  return 0
}

apt_do() {
  local tries=0
  while :; do
    wait_apt_lock || return 1
    if DEBIAN_FRONTEND=noninteractive apt-get \
         -o Dpkg::Options::=--force-confdef \
         -o Dpkg::Options::=--force-confdef \
         -o Dpkg::Options::=--force-confold "$@" </dev/null; then
      return 0
    fi
    tries=$((tries+1))
    if (( tries >= 4 )); then
      fail "apt-get $* falló tras ${tries} intentos."
      return 1
    fi
    warn "apt-get $1 falló (intento ${tries}); reintento en 20s..."
    sleep 20
  done
}

# -----------------------------------------------------------------------------
#  TRAP GLOBAL
# -----------------------------------------------------------------------------
# shellcheck disable=SC2154  # 'rc' se asigna dentro del propio trap
trap 'rc=$?; set +e
      fail "Error (código $rc) en la línea $LINENO: ${BASH_COMMAND}"
      fail "Log: ${LOG_FILE}"
      fail "Ya completado: $(ls "${STATE_DIR}" 2>/dev/null | tr "\n" " ")"
      fail "Relanza el MISMO comando: se reanudará desde el paso que falló."
      sleep 1   # deja que tee vacíe su buffer antes de salir
      exit $rc' ERR

# =============================================================================
#  ARGUMENTOS
# =============================================================================
ACTION="install"
while (( $# > 0 )); do
  case "$1" in
    --status) ACTION="status" ;;
    --reparar|--repair|--fix) ACTION="reparar" ;;
    --diag)   ACTION="diag"   ;;
    --python-version) shift; PYTHON_VERSION="${1:-3.14}" ;;
    --attach) ACTION="attach" ;;
    --reset)  ACTION="reset"  ;;
    --atajos) ACTION="atajos" ;;
    --https)  ACTION="https"  ;;
    -h|--help)
      cat <<AYUDA
bashcore-frappe  ${VERSION_SCRIPT}

  (sin argumentos)   Instala o reanuda el despliegue.
  --status           Muestra los pasos ya completados.
  --reparar          REPARA el arranque de un despliegue ya instalado: habilita
                     los servicios, ordena Supervisor tras MariaDB/Redis y deja
                     el sitio levantándose solo tras un reinicio. NO pregunta
                     nada y NO reinstala. Es lo que hay que usar cuando el
                     sitio no vuelve tras apagar y encender la máquina.
  --diag             Empaqueta TODOS los logs en un .tar.gz para compartir.
  --python-version X.Y  Fuerza la versión de Python (por defecto 3.14).
  --attach           Se reengancha a la consola de la instalación en curso.
  --reset            Borra el progreso (NO desinstala nada).
  --atajos           Añade comandos cortos para bench al usuario del bench:
                     'migrate' en vez de 'bench --site <sitio> migrate'.
                     Si ya están, no los duplica. bench sigue igual.
  --https            Activa, cambia o quita el HTTPS del sitio ya instalado:
                     Let's Encrypt (dominio público) o autofirmado.
  -h, --help         Esta ayuda.

Variables de entorno (pruebas):
  BC_PREFIX=/ruta    Redirige TODAS las escrituras a un sandbox.
AYUDA
      exit 0 ;;
    *) echo "Argumento desconocido: $1 (usa --help)"; exit 2 ;;
  esac
  shift
done

if [[ "$ACTION" == "status" ]]; then
  echo "Pasos completados en ${STATE_DIR}:"
  if [[ -d "$STATE_DIR" ]]; then
    for f in "$STATE_DIR"/*.done; do
      [[ -e "$f" ]] || { echo "  (ninguno)"; break; }
      printf '  %-28s %s\n' "$(basename "$f" .done)" "$(cat "$f")"
    done
  else
    echo "  (ninguno)"
  fi
  exit 0
fi

# --- [S7] Paquete de diagnóstico --------------------------------------------
if [[ "$ACTION" == "diag" ]]; then
  # Un recolector de diagnóstico que se aborta a la primera dificultad es
  # inútil: justo se usa cuando el sistema está roto. Aquí se desactivan
  # errexit Y el trap ERR (recordatorio: 'set +e' NO desactiva el trap), y
  # cada recolector es best-effort.
  set +e
  trap - ERR
  TS="$(date +%Y%m%d-%H%M%S)"
  DIAG_DIR="$(mktemp -d)"
  DIAG_OUT="${ROOTDIR}/bashcore-diagnostico-${TS}.tar.gz"
  echo "Recopilando diagnóstico..."

  # Logs del script y de la fase de usuario.
  cp "$LOG_FILE" "${DIAG_DIR}/01-bashcore.log" 2>/dev/null || true
  for h in "${HOMEBASE}"/*/bashcore-userphase.log; do
    [[ -f "$h" ]] && cp "$h" "${DIAG_DIR}/02-userphase.log"
  done

  # Estado de los pasos completados.
  { echo "== Pasos completados =="; ls -la "$STATE_DIR" 2>/dev/null; } > "${DIAG_DIR}/03-estado.txt"

  # Entorno del sistema.
  {
    echo "== Fecha ==";        date -Is
    echo; echo "== SO ==";     cat /etc/os-release 2>/dev/null
    echo; echo "== Kernel ==";  uname -a
    echo; echo "== Contenedor =="; systemd-detect-virt -c 2>/dev/null || echo "no-contenedor"
    echo; echo "== Memoria ==";  free -h 2>/dev/null
    echo; echo "== Disco ==";    df -h 2>/dev/null
    echo; echo "== Puertos ==";  ss -tlnp </dev/null 2>/dev/null || true
  } > "${DIAG_DIR}/04-sistema.txt" 2>&1

  # Servicios.
  {
    for svc in mariadb redis-server nginx supervisor ssh; do
      echo "===== ${svc} ====="
      (systemctl status "$svc" --no-pager -l </dev/null 2>&1 || true) | sed -n '1,25p' 
      echo
    done
    echo "===== supervisorctl status ====="
    supervisorctl status </dev/null 2>&1 || true
  } > "${DIAG_DIR}/05-servicios.txt" 2>&1

  # Journal de los servicios que suelen fallar.
  {
    for svc in mariadb nginx supervisor; do
      echo "===== journalctl -u ${svc} ====="
      journalctl -u "$svc" -n 60 --no-pager </dev/null 2>&1 || echo "(sin journal)"
      echo
    done
  } > "${DIAG_DIR}/06-journal.txt" 2>&1

  # Versiones de la pila.
  {
    # Una línea por herramienta SIEMPRE: si un comando no imprime nada, la
    # línea quedaría sin cerrar y el informe saldría ilegible.
    for b in bench node npm yarn uv python3 mariadb nginx supervisord wkhtmltopdf screen git; do
      if command -v "$b" >/dev/null 2>&1; then
        v="$( { "$b" --version </dev/null 2>&1 || "$b" -v </dev/null 2>&1 || echo '(no responde)'; } | sed -n '1p' )"
        printf '%-14s %s\n' "$b" "${v:-(sin salida)}"
      else
        printf '%-14s %s\n' "$b" "(ausente)"
      fi
    done
  } > "${DIAG_DIR}/07-versiones.txt" 2>&1

  # Logs internos de bench (sin archivos de configuración: contienen claves).
  for bd in "${HOMEBASE}"/*/frappe-bench; do
    [[ -d "$bd" ]] || continue
    { echo "== ${bd} =="; ls -la "$bd"; echo; echo "== apps =="; ls -la "$bd/apps" 2>/dev/null
      echo; echo "== sites =="; ls -la "$bd/sites" 2>/dev/null; } > "${DIAG_DIR}/08-bench-arbol.txt" 2>&1
    mkdir -p "${DIAG_DIR}/09-bench-logs"
    for lf in "$bd"/logs/*.log; do
      [[ -f "$lf" ]] && tail -n 200 "$lf" > "${DIAG_DIR}/09-bench-logs/$(basename "$lf")" 2>/dev/null
    done
  done

  # Configuración de Nginx y MariaDB (sin secretos).
  mkdir -p "${DIAG_DIR}/10-config"
  cp "${ETC}/mysql/mariadb.conf.d/"*.cnf "${DIAG_DIR}/10-config/" 2>/dev/null || true
  cp "${ETC}/nginx/conf.d/"*.conf        "${DIAG_DIR}/10-config/" 2>/dev/null || true
  cp "${ETC}/ssh/sshd_config.d/99-custom.conf" "${DIAG_DIR}/10-config/" 2>/dev/null || true

  # [H1] HTTPS: sólo datos públicos del certificado. La clave privada nunca
  # entra en el paquete. Va en línea porque las funciones HTTPS se definen
  # más abajo en el archivo y este bloque corre antes.
  {
    for cfg in "${HOMEBASE}"/*/frappe-bench/sites/*/site_config.json; do
      [[ -f "$cfg" ]] || continue
      crt="$(python3 -c 'import json, sys
try:
    print(json.load(open(sys.argv[1])).get("ssl_certificate") or "")
except Exception:
    pass' "$cfg" 2>/dev/null || true)"
      echo "== $(basename "$(dirname "$cfg")") =="
      if [[ -z "$crt" ]]; then
        echo "sin HTTPS"
      else
        echo "ssl_certificate: ${crt}"
        openssl x509 -in "$crt" -noout -subject -issuer -dates -ext subjectAltName 2>&1 \
          || echo "(no se puede leer el certificado)"
      fi
      echo
    done
    if command -v certbot >/dev/null 2>&1; then
      echo "== certbot certificates =="; certbot certificates </dev/null 2>&1
      echo; echo "== certbot.timer =="; systemctl is-enabled certbot.timer 2>&1
    fi
    echo; echo "== bashcore-https.log (últimas 150 líneas) =="
    tail -n 150 "${VARDIR}/log/bashcore-https.log" 2>/dev/null || echo "(no existe)"
  } > "${DIAG_DIR}/11-https.txt" 2>&1

  # Red de seguridad: si alguna contraseña se filtró a un log, se enmascara.
  # [v16.0.6] 'grep' y 'sed' interpretaban la contraseña como expresión
  # regular: con un '.' o un '*' dentro podía no encontrarla —y dejarla en el
  # paquete— o sustituir de más. La búsqueda ahora es literal.
  if [[ -n "${DB_ROOT_PASS:-}" ]] && command -v python3 >/dev/null 2>&1; then
    BC_DIAG_DIR="$DIAG_DIR" BC_SECRETO="$DB_ROOT_PASS" python3 - <<'PYMASK' 2>/dev/null || true
import os, pathlib
raiz = pathlib.Path(os.environ["BC_DIAG_DIR"])
secreto = os.environ["BC_SECRETO"]
if secreto:
    for f in raiz.rglob("*"):
        if not f.is_file():
            continue
        try:
            t = f.read_text(encoding="utf-8", errors="surrogateescape")
        except Exception:
            continue
        if secreto in t:
            f.write_text(t.replace(secreto, "***OCULTA***"),
                         encoding="utf-8", errors="surrogateescape")
PYMASK
  elif [[ -n "${DB_ROOT_PASS:-}" ]]; then
    grep -rlF -- "$DB_ROOT_PASS" "$DIAG_DIR" 2>/dev/null | while read -r f; do
      BC_S="$DB_ROOT_PASS" perl -pi -e 's/\Q$ENV{BC_S}\E/***OCULTA***/g' "$f" 2>/dev/null || true
    done
  fi
  # Cualquier cosa con aspecto de credencial en los .json de sitios queda fuera.
  find "$DIAG_DIR" -name 'site_config.json' -delete 2>/dev/null || true

  if ! tar -czf "$DIAG_OUT" -C "$DIAG_DIR" . 2>/dev/null; then
    echo "No se pudo empaquetar. Los archivos quedan en: ${DIAG_DIR}"
    exit 1
  fi
  rm -rf "$DIAG_DIR"
  chmod 600 "$DIAG_OUT"
  if [[ ! -s "$DIAG_OUT" ]]; then
    echo "El paquete quedó vacío: revisa permisos en ${ROOTDIR}"
    exit 1
  fi
  # [v2.2.0] 'du -h' informa BLOQUES EN DISCO, no bytes: un paquete de 512
  # bytes y uno de 3 KB se veían igual, y no había forma de saber si los
  # recolectores habían recogido algo. Ahora se imprime el tamaño real y un
  # manifiesto, y se avisa cuando el paquete es sospechosamente pequeño.
  DIAG_BYTES="$(stat -c %s "$DIAG_OUT" 2>/dev/null || echo 0)"
  echo
  echo "Paquete de diagnóstico listo:"
  echo "    ${DIAG_OUT}   (${DIAG_BYTES} bytes)"
  echo
  echo "Contenido (tamaño sin comprimir):"
  tar -tzvf "$DIAG_OUT" 2>/dev/null \
    | awk '$3 ~ /^[0-9]+$/ && $3 > 0 {printf "    %8d B  %s\n", $3, $NF}' | sort -k3 || true
  DIAG_CRUDO="$(tar -tzvf "$DIAG_OUT" 2>/dev/null | awk '$3 ~ /^[0-9]+$/ {t+=$3} END{print t+0}')"
  echo "    ---------------------"
  echo "    $(printf '%8d' "${DIAG_CRUDO:-0}") B  total sin comprimir"
  # El juicio se hace sobre el contenido CRUDO, no sobre el .gz: texto repetido
  # comprime tanto que un paquete útil y uno vacío pesan casi lo mismo.
  if (( ${DIAG_CRUDO:-0} < 8192 )); then
    echo
    echo "  AVISO: el paquete trae muy pocos datos (${DIAG_CRUDO:-0} B sin"
    echo "  comprimir). Mira el listado de arriba: los archivos que no"
    echo "  aparecen son recolectores que volvieron vacíos. Los tres que"
    echo "  suelen faltar y por qué:"
    echo "    01-bashcore.log   -> no existe ${LOG_FILE}"
    echo "                         (el despliegue se hizo desde otra ruta)"
    echo "    02-userphase.log  -> ya no está en el home del usuario"
    echo "    06-journal.txt    -> journalctl sin datos persistentes; activa:"
    echo "                         mkdir -p /var/log/journal && systemctl restart systemd-journald"
  fi
  echo
  echo "Descárgalo con:"
  echo "    scp -P <puerto> root@<ip>:${DIAG_OUT} ."
  echo
  echo "Contiene: logs del script y de la fase de usuario, estado de los pasos,"
  echo "servicios, journal, versiones, árbol de bench y configuraciones."
  echo "Las contraseñas se enmascaran y site_config.json se excluye."
  exit 0
fi

# --- Reengancharse a la consola en curso ------------------------------------
if [[ "$ACTION" == "attach" ]]; then
  for h in "${HOMEBASE}"/*/bashcore-userphase.log; do
    if [[ -f "$h" ]]; then
      echo "Siguiendo ${h}  (Ctrl+C para salir; la instalación NO se detiene)"
      tail -n 50 -F "$h"
      exit 0
    fi
  done
  echo "No encontré ninguna instalación en curso."
  echo "Sesiones screen activas:"
  screen -ls 2>/dev/null || true
  exit 1
fi

if [[ "$ACTION" == "reset" ]]; then
  rm -rf "$STATE_DIR"
  echo "Progreso borrado. La próxima ejecución empezará desde la Fase 1."
  exit 0
fi

# =============================================================================
#  DIAGNÓSTICO
# =============================================================================
detectar_instalacion() {
  # Localiza el bench y el usuario propietario sin depender del estado.
  BENCH_DETECTADO=""; USER_DETECTADO=""; SITIO_DETECTADO=""
  local d
  for d in "${HOMEBASE}"/*/frappe-bench; do
    [[ -d "$d/sites" ]] || continue
    BENCH_DETECTADO="$d"
    USER_DETECTADO="$(basename "$(dirname "$d")")"
    break
  done
  [[ -n "$BENCH_DETECTADO" ]] || return 1
  local sd
  for sd in "$BENCH_DETECTADO"/sites/*/; do
    [[ -f "${sd}site_config.json" ]] || continue
    SITIO_DETECTADO="$(basename "$sd")"; break
  done
  return 0
}

# Submenú: se elige qué comprobar en lugar de volcarlo todo de golpe.
menu_diagnostico() {
  while :; do
    say "\n  ${BOLD}¿Qué quieres revisar?${NC}\n\n"
    # El diagnóstico NO limpia: su valor está en poder comparar bloques.
    say "    ${BOLD}1${NC}) Revisar todo (informe completo)\n"
    say "    ${BOLD}2${NC}) Revisar servicios (MariaDB, Redis, Nginx, Supervisor, SSH)\n"
    say "    ${BOLD}3${NC}) Ver puertos a la escucha\n"
    say "    ${BOLD}4${NC}) Revisar Frappe (bench, sitio y aplicaciones)\n"
    say "    ${BOLD}5${NC}) Probar la respuesta HTTP del sitio\n"
    say "    ${BOLD}6${NC}) Ver procesos de Supervisor\n"
    say "    ${BOLD}7${NC}) Ver errores recientes en los registros\n"
    say "    ${BOLD}8${NC}) Ver recursos: memoria, disco e inodos\n"
    say "    ${BOLD}9${NC}) Generar paquete de diagnóstico (.tar.gz)\n"
    say "    ${BOLD}R${NC}) Reparar el arranque: que el sitio vuelva solo tras reiniciar\n"
    say "    ${BOLD}0${NC}) Volver al menú principal\n\n  > "
    local op; read -r op || op=0
    case "$(trim "${op}")" in
      1) diagnostico todo ;;
      2) diagnostico servicios ;;
      3) diagnostico puertos ;;
      4) diagnostico frappe ;;
      5) diagnostico sitio ;;
      6) diagnostico supervisor ;;
      7) diagnostico errores ;;
      8) diagnostico recursos ;;
      9) generar_diag ;;
      R|r|reparar|10) reparar_arranque ;;
      0) return 0 ;;
      *) say "  ${RED}Opción no válida. Elige una de la lista.${NC}\n" ;;
    esac
  done
}

diagnostico() {
  local que="${1:-todo}" fallos=0
  say "\n${BOLD}  DIAGNÓSTICO DEL SISTEMA${NC}\n\n"

  chk() {  # descripción · comando
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then
      say "    ${GREEN}[ OK ]${NC} ${d}\n"
    else
      say "    ${RED}[FALLA]${NC} ${d}\n"; fallos=$((fallos+1))
    fi
  }

  if [[ "$que" == todo || "$que" == servicios ]]; then
  say "  ${BOLD}Servicios${NC}\n"
  local svc
  for svc in mariadb redis-server nginx supervisor ssh; do
    chk "$svc" systemctl is-active --quiet "$svc"
  done

  fi

  if [[ "$que" == todo || "$que" == puertos ]]; then
  say "\n  ${BOLD}Puertos a la escucha${NC}\n"
  local p
  for p in 80 3306; do
    chk "puerto ${p}" bash -c "ss -H -tln | grep -q ':${p}[[:space:]]'"
  done
  local sshp
  sshp="$(awk '/^Port /{print $2; exit}' "${ETC}/ssh/sshd_config.d/99-custom.conf" 2>/dev/null)"
  [[ -n "${sshp:-}" ]] && chk "SSH en el puerto ${sshp}" bash -c "ss -H -tln | grep -q ':${sshp}[[:space:]]'"

  fi

  if [[ "$que" == todo || "$que" == frappe || "$que" == sitio ]]; then
  say "\n  ${BOLD}Instalación de Frappe${NC}\n"
  if detectar_instalacion; then
    say "    ${GREEN}[ OK ]${NC} bench en ${BENCH_DETECTADO} (usuario ${USER_DETECTADO})\n"
    if [[ -n "$SITIO_DETECTADO" ]]; then
      say "    ${GREEN}[ OK ]${NC} sitio: ${SITIO_DETECTADO}\n"
      say "\n  ${BOLD}Aplicaciones instaladas${NC}\n"
      su - "$USER_DETECTADO" -c "cd '${BENCH_DETECTADO}' && bench --site '${SITIO_DETECTADO}' list-apps" 2>/dev/null \
        | sed 's/^/      /' > /tmp/.bc_apps 2>/dev/null || true
      if [[ -s /tmp/.bc_apps ]]; then
        while IFS= read -r l; do say "${l}\n"; done < /tmp/.bc_apps
      else
        say "      ${YELLOW}(no se pudo consultar)${NC}\n"; fallos=$((fallos+1))
      fi
      rm -f /tmp/.bc_apps

      say "\n  ${BOLD}Respuesta del sitio${NC}\n"
      local codigo
      # [v2.2.0] curl YA imprime '000' cuando no conecta, y ADEMÁS sale con
      # código != 0: el '|| echo 000' añadía un segundo 000 y se leía "000000".
      # [H1] Con HTTPS el 80 responde 301: se prueba el 443 y la redirección.
      https_rutas "$BENCH_DETECTADO" "$SITIO_DETECTADO"
      if [[ -n "$HTTPS_CRT" ]]; then
        codigo="$(https_codigo_https "$SITIO_DETECTADO")"
        if [[ "$codigo" =~ ^(200|302|303)$ ]]; then
          say "    ${GREEN}[ OK ]${NC} HTTPS ${codigo} en https://${SITIO_DETECTADO}/\n"
        else
          say "    ${RED}[FALLA]${NC} HTTPS ${codigo}: el sitio no responde\n"; fallos=$((fallos+1))
        fi
        codigo="$(https_codigo_http "$SITIO_DETECTADO")"
        if [[ "$codigo" == 301 ]]; then
          say "    ${GREEN}[ OK ]${NC} http:// redirige a https:// (301)\n"
        else
          say "    ${RED}[FALLA]${NC} http:// devolvió ${codigo} en vez de 301\n"; fallos=$((fallos+1))
        fi
        # [I2] Por la IP: probar sólo el nombre daba OK con la IP rota.
        local ip
        while read -r ip; do
          [[ -n "$ip" ]] || continue
          codigo="$(https_codigo_ip "$ip")"
          if [[ "$codigo" =~ ^(200|302|303)$ ]]; then
            say "    ${GREEN}[ OK ]${NC} HTTPS ${codigo} en https://${ip}/\n"
          else
            say "    ${RED}[FALLA]${NC} HTTPS ${codigo} en https://${ip}/: la IP no lleva al sitio.\n"
            say "           Arreglo: bash $0 --https y vuelve a aplicar el mismo HTTPS.\n"
            fallos=$((fallos+1))
          fi
        done < <(https_ips_servidor)
        https_cert_info "$HTTPS_CRT"
        if (( ! HTTPS_EXISTE )); then
          say "    ${RED}[FALLA]${NC} falta el certificado ${HTTPS_CRT}\n"; fallos=$((fallos+1))
        elif (( HTTPS_DIAS < 0 )); then
          say "    ${RED}[FALLA]${NC} certificado ${HTTPS_TIPO} VENCIDO el ${HTTPS_VENCE}\n"; fallos=$((fallos+1))
        else
          say "    ${GREEN}[ OK ]${NC} certificado ${HTTPS_TIPO}: vence el ${HTTPS_VENCE} (${HTTPS_DIAS} días)\n"
        fi
      else
        codigo="$(https_codigo_http "$SITIO_DETECTADO")"
        if [[ "$codigo" =~ ^(200|302|303)$ ]]; then
          say "    ${GREEN}[ OK ]${NC} HTTP ${codigo} en http://${SITIO_DETECTADO}/\n"
        else
          say "    ${RED}[FALLA]${NC} HTTP ${codigo}: el sitio no responde\n"; fallos=$((fallos+1))
        fi
      fi
    else
      say "    ${RED}[FALLA]${NC} no se encontró ningún sitio creado\n"; fallos=$((fallos+1))
    fi
  else
    say "    ${RED}[FALLA]${NC} no hay ninguna instalación de Frappe en ${HOMEBASE}\n"
    fallos=$((fallos+1))
  fi

  fi

  if [[ "$que" == todo || "$que" == supervisor ]]; then
  say "\n  ${BOLD}Procesos de Supervisor${NC}\n"
  if command -v supervisorctl >/dev/null 2>&1; then
    supervisorctl status 2>/dev/null | sed 's/^/      /' > /tmp/.bc_sup || true
    if [[ -s /tmp/.bc_sup ]]; then
      while IFS= read -r l; do say "${l}\n"; done < /tmp/.bc_sup
      grep -qv RUNNING /tmp/.bc_sup && fallos=$((fallos+1))
    else
      say "      ${YELLOW}(sin procesos registrados)${NC}\n"; fallos=$((fallos+1))
    fi
    rm -f /tmp/.bc_sup
  fi

  fi

  if [[ "$que" == todo || "$que" == errores ]]; then
  say "\n  ${BOLD}Errores recientes en los registros${NC}\n"
  local encontrados=0 lf
  if [[ -n "${BENCH_DETECTADO:-}" ]]; then
    for lf in "$BENCH_DETECTADO"/logs/*.error.log "$BENCH_DETECTADO"/logs/*.log; do
      [[ -f "$lf" ]] || continue
      local n; n="$(grep -ciE 'traceback|error|exception' "$lf" 2>/dev/null || echo 0)"
      if (( n > 0 )); then
        say "    ${YELLOW}${n}${NC} coincidencias en $(basename "$lf")\n"
        grep -iE 'traceback|error|exception' "$lf" 2>/dev/null | tail -2 | cut -c1-90 | sed 's/^/        /' > /tmp/.bc_err || true
        while IFS= read -r l; do say "${l}\n"; done < /tmp/.bc_err
        rm -f /tmp/.bc_err
        encontrados=1
      fi
    done
  fi
  (( encontrados == 0 )) && say "    ${GREEN}sin errores relevantes${NC}\n"
  fi

  if [[ "$que" == todo || "$que" == recursos ]]; then
    say "\n  ${BOLD}Recursos${NC}\n"
    say "    memoria disponible: $(awk '/MemAvailable/{print int($2/1024)"MB"}' /proc/meminfo 2>/dev/null)"
    say "   ·  swap: $(awk '/SwapTotal/{print int($2/1024)"MB"}' /proc/meminfo 2>/dev/null)\n"
    say "    disco: $( { df -h / 2>/dev/null || true; } | tail -1 | awk '{print $4" libres de "$2}')\n"
    say "    inodos: $( { df -i / 2>/dev/null || true; } | tail -1 | awk '{print $5" usados"}')\n"
  fi

  say "\n  ${BOLD}Resumen${NC}: "
  if (( fallos == 0 )); then
    say "${GREEN}todo correcto${NC}\n\n"
  else
    say "${RED}${fallos} comprobación(es) con problemas${NC}\n"
    say "  Repáralo con:                   bash $0 --reparar\n"
    say "  Genera el paquete completo con: bash $0 --diag\n\n"
  fi
  return 0
}

generar_diag() {
  say "\n  Generando el paquete de diagnóstico...\n"
  bash "$0" --diag 2>/dev/null | sed 's/^/  /' > /tmp/.bc_dg || true
  while IFS= read -r l; do say "${l}\n"; done < /tmp/.bc_dg
  rm -f /tmp/.bc_dg
  return 0
}

# =============================================================================
#  DESINSTALACIÓN
# =============================================================================
desinstalar() {
  say "\n${RED}${BOLD}  DESINSTALACIÓN COMPLETA${NC}\n\n"
  detectar_instalacion || true
  say "  Se eliminará TODO lo que instaló este script:\n\n"
  say "    · Procesos y configuración de Supervisor\n"
  say "    · Configuración de Nginx y sus cabeceras\n"
  say "    · Los certificados HTTPS del sitio (autofirmado y Let's Encrypt)\n"
  say "    · Bases de datos de Frappe y sus usuarios en MariaDB\n"
  say "    · El directorio ${BENCH_DETECTADO:-<bench>} completo\n"
  say "    · Paquetes: mariadb-server, redis, nginx, supervisor, wkhtmltopdf\n"
  say "    · El repositorio de MariaDB y la configuración frappe.cnf\n"
  say "    · La entrada del sitio en /etc/hosts y el banner de acceso\n"
  say "    · El endurecimiento de SSH (vuelve al puerto 22 por defecto)\n"
  say "    · Los permisos sudo y el estado del despliegue\n\n"
  say "  ${YELLOW}El usuario del sistema y su home NO se borran por defecto:${NC}\n"
  say "  ${YELLOW}pueden contener trabajo tuyo. Se pregunta aparte.${NC}\n\n"
  say "  Escribe ${BOLD}DESINSTALAR${NC} para confirmar (cualquier otra cosa cancela): "
  local c; read -r c || c=""
  if [[ "$(trim "$c")" != "DESINSTALAR" ]]; then
    say "\n  Cancelado. No se ha tocado nada.\n\n"; return 0
  fi
  say "\n"

  paso_des() { say "    ${BLUE}·${NC} $*\n"; }

  # 1. Detener y desregistrar los procesos
  paso_des "Deteniendo Supervisor y Nginx"
  supervisorctl stop all >/dev/null 2>&1 || true
  rm -f "${ETC}/supervisor/conf.d/frappe-bench.conf" 2>/dev/null || true
  supervisorctl reread >/dev/null 2>&1 || true
  supervisorctl update >/dev/null 2>&1 || true
  systemctl stop nginx supervisor >/dev/null 2>&1 || true

  # 2. Configuración de Nginx
  paso_des "Eliminando la configuración de Nginx"
  rm -f "${ETC}/nginx/conf.d/frappe-bench.conf" \
        "${ETC}/nginx/conf.d/00-bashcore-hardening.conf" 2>/dev/null || true
  [[ -f "${ETC}/nginx/nginx.conf.bashcore.bak" ]] && \
    mv "${ETC}/nginx/nginx.conf.bashcore.bak" "${ETC}/nginx/nginx.conf"

  # 2.b Certificados HTTPS [H1]. certbot sólo se desinstala si lo instaló
  # este script: puede estar gestionando certificados de otros dominios.
  local certbot_nuestro=0
  [[ -f "${HTTPS_DIR}/.certbot-por-bashcore" ]] && certbot_nuestro=1
  if [[ -n "${SITIO_DETECTADO:-}" && -d "${ETC}/letsencrypt/live/${SITIO_DETECTADO}" ]] \
     && command -v certbot >/dev/null 2>&1; then
    paso_des "Eliminando el certificado de Let's Encrypt de ${SITIO_DETECTADO}"
    certbot delete --cert-name "$SITIO_DETECTADO" --non-interactive >/dev/null 2>&1 || true
  fi
  rm -rf "$HTTPS_DIR" 2>/dev/null || true

  # 3. Bases de datos del sitio
  paso_des "Eliminando bases de datos y usuarios de Frappe en MariaDB"
  if [[ -n "${BENCH_DETECTADO:-}" && -n "${SITIO_DETECTADO:-}" ]]; then
    local dbname
    dbname="$(grep -oP '"db_name"\s*:\s*"\K[^"]+' \
      "${BENCH_DETECTADO}/sites/${SITIO_DETECTADO}/site_config.json" 2>/dev/null || true)"
    if [[ -n "${dbname:-}" ]]; then
      say "      base de datos: ${dbname}\n"
      say "      contraseña de root de MariaDB (Enter para omitir): "
      local dbp; read -rs dbp; say "\n"
      if [[ -n "$dbp" ]]; then
        mariadb -u root -p"$dbp" -e "DROP DATABASE IF EXISTS \`${dbname}\`; DROP USER IF EXISTS '${dbname}'@'localhost'; FLUSH PRIVILEGES;" \
          >/dev/null 2>&1 && say "      ${GREEN}eliminada${NC}\n" || say "      ${YELLOW}no se pudo eliminar${NC}\n"
      fi
    fi
  fi

  # 4. El bench completo
  if [[ -n "${BENCH_DETECTADO:-}" && -d "$BENCH_DETECTADO" ]]; then
    paso_des "Eliminando ${BENCH_DETECTADO}"
    rm -rf "$BENCH_DETECTADO"
  fi
  rm -rf "${HOMEBASE}"/*/frappe-bench.roto-* "${HOMEBASE}"/*/frappe-bench.fallido-* 2>/dev/null || true

  # 5. Paquetes y repositorios
  paso_des "Desinstalando paquetes (MariaDB, Redis, Nginx, Supervisor, wkhtmltopdf)"
  systemctl stop mariadb redis-server >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y \
    mariadb-server mariadb-client redis-server nginx supervisor wkhtmltox \
    >/dev/null 2>&1 || true
  if (( certbot_nuestro )); then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y certbot >/dev/null 2>&1 || true
  fi
  DEBIAN_FRONTEND=noninteractive apt-get autoremove -y >/dev/null 2>&1 || true
  rm -rf "${ETC}/mysql/mariadb.conf.d/frappe.cnf" "${ETC}/mysql/mariadb.conf.d/zz-lxc.cnf" \
         "${VARDIR}/lib/mysql" "${ETC}/apt/sources.list.d/"mariadb* 2>/dev/null || true
  rm -f "${ETC}/mysql/mariadb.conf.d/zz-arm64.cnf" 2>/dev/null || true   # [ARM]

  # 6. Herramientas del usuario operativo
  if [[ -n "${USER_DETECTADO:-}" ]]; then
    paso_des "Eliminando bench, NVM y uv del usuario ${USER_DETECTADO}"
    rm -rf "${HOMEBASE}/${USER_DETECTADO}/.nvm" \
           "${HOMEBASE}/${USER_DETECTADO}/.local/share/pipx" \
           "${HOMEBASE}/${USER_DETECTADO}/.local/share/uv" \
           "${HOMEBASE}/${USER_DETECTADO}/.local/bin/bench" \
           "${HOMEBASE}/${USER_DETECTADO}/.cache/yarn" 2>/dev/null || true
    sed -i '/BASHCORE-ENV/,/\/BASHCORE-ENV/d' "${HOMEBASE}/${USER_DETECTADO}/.bashrc" 2>/dev/null || true
    # [T3] Los atajos de bench. El .local.sh es del usuario: se conserva.
    sed -i '/FRAPPE-ATAJOS/,/\/FRAPPE-ATAJOS/d' "${HOMEBASE}/${USER_DETECTADO}/.bashrc" 2>/dev/null || true
    rm -f "${HOMEBASE}/${USER_DETECTADO}/.frappe-atajos.sh" \
          "${HOMEBASE}/${USER_DETECTADO}/.frappe-atajos.sh.bak" 2>/dev/null || true
  fi
  rm -f /usr/local/bin/bench /usr/local/bin/node /usr/bin/node \
        /usr/local/bin/npm /usr/local/bin/yarn 2>/dev/null || true

  # 7. Reversión del endurecimiento de SSH
  paso_des "Revirtiendo el endurecimiento de SSH (vuelve al puerto 22)"
  rm -f "${ETC}/ssh/sshd_config.d/99-custom.conf" 2>/dev/null || true
  if sshd -t 2>/dev/null; then
    systemctl restart ssh >/dev/null 2>&1 || true
    say "      ${GREEN}SSH restaurado${NC}\n"
  else
    say "      ${YELLOW}revisa la configuración de SSH antes de reiniciar${NC}\n"
  fi

  # 8. Rastros restantes
  paso_des "Eliminando permisos sudo, banner, hosts, logs y estado"
  rm -f "${ETC}/sudoers.d/99-bashcore-install" "${ETC}/sudoers.d/99-bashcore-frappe" 2>/dev/null || true
  rm -f "${ETC}/tmpfiles.d/sshd-run.conf" "${ETC}/needrestart/conf.d/99-bashcore.conf" 2>/dev/null || true
  [[ -n "${SITIO_DETECTADO:-}" ]] && sed -i "/[[:space:]]${SITIO_DETECTADO}\$/d" "${ETC}/hosts" 2>/dev/null || true
  : > "${ETC}/issue.net" 2>/dev/null || true
  rm -rf "${VARDIR}/lib/bashcore-frappe"* "${VARDIR}/lib/bashcore" 2>/dev/null || true
  rm -f "${VARDIR}/log/bashcore-frappe"*.log* "$HTTPS_LOG" 2>/dev/null || true
  rm -f "${ROOTDIR}/bashcore-credenciales-"*.txt 2>/dev/null || true

  # 9. El usuario, sólo si se pide expresamente
  if [[ -n "${USER_DETECTADO:-}" ]] && id "$USER_DETECTADO" &>/dev/null; then
    say "\n  ¿Eliminar también el usuario '${USER_DETECTADO}' y su carpeta personal?\n"
    if ask_yn "  Se perderá todo lo que haya dentro" n; then
      pkill -u "$USER_DETECTADO" 2>/dev/null || true
      sleep 2
      userdel -r "$USER_DETECTADO" 2>/dev/null && say "      ${GREEN}usuario eliminado${NC}\n" \
        || say "      ${YELLOW}no se pudo eliminar${NC}\n"
    else
      say "      usuario conservado\n"
    fi
  fi

  say "\n  ${GREEN}${BOLD}Desinstalación terminada.${NC}\n"
  say "  El sistema queda como antes del despliegue.\n"
  say "  ${YELLOW}Recuerda:${NC} SSH ha vuelto al puerto 22.\n\n"
  return 0
}

# =============================================================================
#  ATAJOS DE BENCH
# =============================================================================
# [T1] Comandos cortos para el usuario del bench: 'migrate' en lugar de
# 'cd ~/frappe-bench && bench --site <sitio> migrate'. Son funciones de bash
# con nombres propios: bench NO se toca y sigue funcionando igual.
#
# Dos piezas en el home del usuario:
#   ~/.frappe-atajos.sh    las funciones (lo genera atajos_contenido)
#   ~/.bashrc              un bloque FRAPPE-ATAJOS que lo carga
# Las dos se escriben una sola vez: volver a instalar no duplica nada.
#
# Sube ATAJOS_VERSION cada vez que cambies el contenido: así se ve en la
# primera línea del archivo instalado qué versión tiene cada servidor.
ATAJOS_VERSION="3"

atajos_contenido() {
  printf '# frappe-atajos v%s · generado por frappe-setup.sh\n' "$ATAJOS_VERSION"
  cat <<'FRAPPE_ATAJOS_EOF'
# =============================================================================
#  Atajos de bench. Escribe 'atajos' para ver la lista.
#
#  frappe-setup.sh reemplaza este archivo cuando cambia: tus atajos propios
#  van en ~/.frappe-atajos.local.sh, que se carga al final.
#  Nada de esto sustituye a bench: 'bench --site <sitio> migrate' sigue igual.
#  Si un atajo tapa un programa del sistema, llega a él con: command <nombre>
# =============================================================================

# Sólo bash interactivo: Supervisor, cron y los scripts no ven estos nombres.
[ -n "${BASH_VERSION:-}" ] || return 0
case $- in *i*) ;; *) return 0 ;; esac

: "${FRAPPE_BENCH:=$HOME/frappe-bench}"

# --- Base ----------------------------------------------------------------------
# ¿Es un sitio de este bench?
_fa_es_sitio() { [ -n "${1:-}" ] && [ -f "$FRAPPE_BENCH/sites/$1/site_config.json" ]; }

# El sitio activo, en este orden:
#   1. FRAPPE_SITE, si está puesta.
#   2. default_site de sites/common_site_config.json: lo escribe 'bench use'
#      en Frappe 15 y 16.
#   3. sites/currentsite.txt, donde lo guardaban versiones antiguas.
#   4. El único sitio del bench, si sólo hay uno.
_fa_sitio() {
  local s="" d n=0 unico=""
  if [ -n "${FRAPPE_SITE:-}" ]; then printf '%s\n' "$FRAPPE_SITE"; return 0; fi
  if [ -f "$FRAPPE_BENCH/sites/common_site_config.json" ]; then
    s="$(sed -n 's/.*"default_site"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
          "$FRAPPE_BENCH/sites/common_site_config.json" | head -n 1)"
  fi
  if [ -z "$s" ] && [ -s "$FRAPPE_BENCH/sites/currentsite.txt" ]; then
    s="$(head -n 1 "$FRAPPE_BENCH/sites/currentsite.txt" | tr -d '[:space:]')"
  fi
  if [ -z "$s" ]; then
    for d in "$FRAPPE_BENCH"/sites/*/; do
      [ -f "${d}site_config.json" ] || continue
      n=$((n + 1)); unico="$(basename "$d")"
    done
    [ "$n" -eq 1 ] && s="$unico"
  fi
  if [ -n "$s" ]; then printf '%s\n' "$s"; return 0; fi
  echo "No hay sitio activo. Fíjalo con: sitio <nombre>" >&2
  return 1
}

# bench dentro del bench, en un subshell: nunca te cambia de carpeta.
_fb() {
  if [ ! -d "$FRAPPE_BENCH" ]; then
    echo "No encuentro el bench en $FRAPPE_BENCH" >&2; return 1
  fi
  ( cd "$FRAPPE_BENCH" && command bench "$@" )
}

# Igual que _fb, con el sitio activo.
_fs() {
  local s
  s="$(_fa_sitio)" || return 1
  _fb --site "$s" "$@"
}

# Como _fs, pero si el primer argumento tras el comando es un sitio del bench,
# se usa ese sitio sólo esta vez: 'migrate otro.local'.
_fsx() {
  local cmd="$1" s
  shift
  if _fa_es_sitio "${1:-}"; then
    s="$1"; shift
    _fb --site "$s" "$cmd" "$@"
  else
    _fs "$cmd" "$@"
  fi
}

# _fsen <sitio|''> comando...: con sitio, ése (si existe); vacío, el activo.
# Un sitio mal escrito es un error: nunca se aplica al activo por descuido.
_fsen() {
  local s="$1"
  shift
  if [ -z "$s" ]; then _fs "$@"; return; fi
  if ! _fa_es_sitio "$s"; then
    echo "No existe el sitio «$s» en $FRAPPE_BENCH/sites" >&2; return 1
  fi
  _fb --site "$s" "$@"
}

_fa_paso() { printf '\033[1;36m>\033[0m %s\n' "$*"; }
_fa_uso()  { printf 'Uso: %s\n' "$*" >&2; return 2; }

# --- Día a día -------------------------------------------------------------------
# Los que actúan sobre un sitio aceptan otro como primer argumento.
migrate()     { _fsx migrate "$@"; }
restart()     { _fb restart "$@"; }
console()     { _fsx console "$@"; }
fdb()         { _fsx mariadb "$@"; }       # 'mariadb' ya es el cliente del sistema
list-apps()   { _fsx list-apps "$@"; }
version()     { _fb version "$@"; }
backup()      { _fsx backup "$@" --with-files; }
doctor()      { _fsx doctor "$@"; }
fwatch()      { _fb watch "$@"; }          # 'watch' ya es un programa de Ubuntu
clear-cache() { _fsx clear-cache "$@" && _fsx clear-website-cache "$@"; }

# build compila para todo el bench: no lleva sitio. 'build hrms' sólo esa app.
build() {
  case "${1:-}" in
    ''|-*) _fb build "$@" ;;
    *) local app="$1"; shift; _fb build --app "$app" "$@" ;;
  esac
}

# maint on|off [sitio]
maint() {
  case "${1:-}" in
    on|off) _fsen "${2:-}" set-maintenance-mode "$1" ;;
    *) _fa_uso "maint on|off [sitio]" ;;
  esac
}

# scheduler on|off|status [sitio]
scheduler() {
  local accion
  case "${1:-}" in
    on)  accion=enable ;;
    off) accion=disable ;;
    status|pause|resume) accion="$1" ;;
    *) _fa_uso "scheduler on|off|status [sitio]"; return ;;
  esac
  _fsen "${2:-}" scheduler "$accion"
}

# --- Apps ------------------------------------------------------------------------
install-app() {
  [ $# -gt 0 ] || { _fa_uso "install-app [sitio] <app> [app...]"; return; }
  _fsx install-app "$@"
}

# ¿Es un enlace? URL, ruta local o el atajo de una llave (github-x:org/repo).
_fa_es_enlace() {
  case "$1" in
    http://*|https://*|git@*|ssh://*|/*|./*) return 0 ;;
  esac
  [[ "$1" =~ ^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]
}

# github-izone-core:izone/mi_app  ->  git@github-izone-core:izone/mi_app.git
_fa_enlace() {
  case "$1" in
    http://*|https://*|git@*|ssh://*|/*|./*) printf '%s\n' "$1"; return 0 ;;
  esac
  local u="git@$1"
  [[ "$u" == *.git ]] || u="$u.git"
  printf '%s\n' "$u"
}

# add-app <enlace> [rama]. También acepta el nombre de la app en cualquier
# posición (se reconoce cuál palabra es el enlace).
add-app() {
  local t enlace="" antes=() despues=()
  for t in "$@"; do
    if [ -z "$enlace" ] && _fa_es_enlace "$t"; then enlace="$t"
    elif [ -z "$enlace" ]; then antes+=("$t")
    else despues+=("$t"); fi
  done
  if [ -z "$enlace" ]; then
    _fa_uso "add-app <enlace> [rama]    p. ej.: add-app github-izone-core:izone/mi_app version-15"
    return
  fi
  if [ $(( ${#antes[@]} + ${#despues[@]} )) -gt 2 ]; then
    _fa_uso "add-app <enlace> [rama]    (sobran palabras)"; return
  fi
  local app="" rama="" url
  if   [ ${#antes[@]} -eq 2 ];   then app="${antes[0]}";   rama="${antes[1]}"
  elif [ ${#antes[@]} -eq 1 ];   then app="${antes[0]}";   rama="${despues[0]:-}"
  elif [ ${#despues[@]} -eq 2 ]; then app="${despues[0]}"; rama="${despues[1]}"
  else rama="${despues[0]:-}"; fi
  url="$(_fa_enlace "$enlace")"
  if [ -z "$app" ]; then app="${url##*/}"; app="${app##*:}"; app="${app%.git}"; fi
  if [ -n "$rama" ]; then
    _fa_paso "bench get-app --branch $rama $url"
    _fb get-app --branch "$rama" "$url" || return
  else
    _fa_paso "bench get-app $url"
    _fb get-app "$url" || return
  fi
  if [ -d "$FRAPPE_BENCH/apps/$app" ]; then
    echo "Para instalarla en el sitio:  install-app $app"
  else
    echo "Descargada. Mira su nombre con 'ls $FRAPPE_BENCH/apps' e instálala con: install-app <nombre>"
  fi
}

# --- Combinaciones -----------------------------------------------------------------
_fa_deploy_fallo() {
  printf '\033[1;31mX\033[0m Falló «%s». El sitio %s sigue en modo mantenimiento.\n' "$1" "$2" >&2
  echo "  Corrige el error y vuelve a ejecutar deploy, o quítalo con: maint off $2" >&2
}

# deploy [sitio]. Lo de siempre después de actualizar una app. Se detiene en
# el primer fallo y deja el mantenimiento puesto: nadie entra a un sitio a
# medio migrar.
deploy() {
  local s
  if [ -n "${1:-}" ]; then
    if ! _fa_es_sitio "$1"; then
      echo "No existe el sitio «$1» en $FRAPPE_BENCH/sites" >&2; return 1
    fi
    s="$1"
  else
    s="$(_fa_sitio)" || return 1
  fi
  _fa_paso "Sitio: $s"
  _fa_paso "1/6 mantenimiento on"
  _fb --site "$s" set-maintenance-mode on || { echo "No se pudo activar el mantenimiento: no hice nada más." >&2; return 1; }
  _fa_paso "2/6 migrate";     _fb --site "$s" migrate || { _fa_deploy_fallo migrate "$s"; return 1; }
  _fa_paso "3/6 build";       _fb build               || { _fa_deploy_fallo build "$s"; return 1; }
  _fa_paso "4/6 clear-cache"
  { _fb --site "$s" clear-cache && _fb --site "$s" clear-website-cache; } || { _fa_deploy_fallo clear-cache "$s"; return 1; }
  _fa_paso "5/6 restart";     _fb restart             || { _fa_deploy_fallo restart "$s"; return 1; }
  _fa_paso "6/6 mantenimiento off"
  _fb --site "$s" set-maintenance-mode off || { echo "Todo aplicado, pero el mantenimiento sigue puesto. Quítalo con: maint off $s" >&2; return 1; }
  echo "deploy terminado."
}

logs() {
  local f
  case "${1:-worker}" in
    web)       f=web.error.log ;;
    worker)    f=worker.error.log ;;
    scheduler) f=schedule.error.log ;;
    socketio)  f=node-socketio.error.log ;;
    *) _fa_uso "logs [web|worker|scheduler|socketio]"; return ;;
  esac
  tail -n 50 -F "$FRAPPE_BENCH/logs/$f"
}

estado() {
  supervisorctl status
  _fs doctor
}

# --- Navegación ------------------------------------------------------------------
bcd() { cd "$FRAPPE_BENCH" || return; }   # el único que sí te cambia de carpeta

# Sin nombre: muestra el sitio activo y los que hay. Con nombre: lo cambia.
sitio() {
  local s d
  if [ -z "${1:-}" ]; then
    s="$(_fa_sitio 2>/dev/null)" || s="(ninguno)"
    echo "Sitio activo: $s"
    echo "Sitios del bench:"
    for d in "$FRAPPE_BENCH"/sites/*/; do
      [ -f "${d}site_config.json" ] && echo "  $(basename "$d")"
    done
    return 0
  fi
  if [ ! -f "$FRAPPE_BENCH/sites/$1/site_config.json" ]; then
    echo "No existe el sitio «$1» en $FRAPPE_BENCH/sites" >&2; return 1
  fi
  _fb use "$1" && export FRAPPE_SITE="$1" && echo "Sitio activo: $1"
}

# --- Todos los comandos de bench ----------------------------------------------------
# Comandos de bench 5.31 y de Frappe 16 (los de Frappe 15 son un subconjunto).
# A un comando propio de bench, '--site' lo haría fallar: van sin sitio.
_FA_SIN_SITIO=" app-cache backup-all-sites completions config disable-production download-translations drop exclude-app find get get-app include-app init install migrate-env new-app pip remote-reset-url remote-set-url remote-urls remove remove-app renew-lets-encrypt restart retry-upgrade rm set-mariadb-host set-nginx-port set-redis-cache-host set-redis-queue-host set-redis-socketio-host set-ssl-certificate set-ssl-key set-url-root setup socketio src start switch-to-branch switch-to-develop update validate-dependencies build create-patch create-rq-users drop-site list-sites make-app migrate-to new-site purge-jobs schedule setup-chrome use version watch worker worker-pool "
# Comandos de Frappe que actúan sobre un sitio.
_FA_CON_SITIO=" add-database-index add-system-manager add-to-email-queue add-to-hosts add-user backup browse build-message-files build-search-index bulk-rename bypass-patch clear-cache clear-log-table clear-website-cache console convert-sidebar-fixtures data-import db-console describe-database-table destroy-all-sessions disable-scheduler disable-user doctor enable-scheduler execute export-csv export-doc export-fixtures export-json get-untranslated import-doc import-translations install-app jupyter list-apps mariadb migrate migrate-translations new-language ngrok partial-restore postgres publish-realtime ready-for-migration rebuild-global-search reinstall reload-doc reload-doctype remove-from-installed-apps request reset-perms restore run-parallel-tests run-patch run-tests run-ui-tests scheduler serve set-admin-password set-config set-last-active-for-user set-maintenance-mode set-password show-config show-pending-jobs sqlite start-recording stop-recording sync-desktop-icons transform-database trigger-scheduler-event trim-database trim-tables uninstall-app update-translations "
# Borran datos, desmontan producción o la cambian de rama: piden confirmación.
_FA_PELIGRO=" drop-site reinstall restore partial-restore trim-database trim-tables uninstall-app remove-from-installed-apps transform-database clear-log-table purge-jobs destroy-all-sessions reset-perms bulk-rename migrate-to drop update start remove-app disable-production switch-to-branch switch-to-develop migrate-env "
# Subcomandos de 'setup' que cambian producción o el acceso al servidor.
_FA_SETUP_PELIGRO=" production ssh-port firewall fail2ban sudoers role "
# Sin atajo propio aunque estén libres: alias de otros (get, remove, rm),
# instaladores del sistema (install, init) o nombres que confunden (pip, find).
_FA_NO_AUTO=" get remove rm install init pip find watch mariadb "

_fa_confirmar() {   # _fa_confirmar <mensaje> <palabra>
  local r
  printf '\033[1;33m!\033[0m %s\n' "$1" >&2
  read -r -p "  Escribe «$2» para continuar (otra cosa cancela): " r
  [ "$r" = "$2" ] && return 0
  echo "  Cancelado: no se ejecutó nada." >&2
  return 1
}

# _fa_cmd <comando> [args]: ejecuta un comando de bench con o sin sitio según
# corresponda, y con confirmación si es peligroso. Lo usan 'b' y los atajos
# automáticos. En los de sitio, un sitio como primer argumento vale sólo esa vez.
_fa_cmd() {
  local c="$1" obj
  case "$_FA_PELIGRO" in
    *" $c "*)
      if [ "$c" = drop-site ] && [ -n "${2:-}" ]; then
        _fa_confirmar "«drop-site» borra el sitio $2: base de datos y archivos." "$2" || return 1
      else
        case "$_FA_SIN_SITIO" in
          *" $c "*) _fa_confirmar "«$c» afecta a todo el bench y a producción." "si" || return 1 ;;
          *) if _fa_es_sitio "${2:-}"; then obj="$2"; else obj="$(_fa_sitio)" || return 1; fi
             _fa_confirmar "«$c» puede borrar datos del sitio $obj." "$obj" || return 1 ;;
        esac
      fi ;;
  esac
  if [ "$c" = setup ]; then
    case "$_FA_SETUP_PELIGRO" in
      *" ${2:-} "*) _fa_confirmar "«setup ${2:-}» cambia producción o el acceso al servidor." "si" || return 1 ;;
    esac
  fi
  case "$_FA_SIN_SITIO" in
    *" $c "*) _fb "$@" ;;
    *) shift; _fsx "$c" "$@" ;;
  esac
}

# Comodín: cualquier comando, también los que chocan con un programa del
# sistema (b find, b pip) o si quieres pasar opciones de bench (b --version).
b() {
  [ $# -gt 0 ] || { _fa_uso "b <comando> [argumentos]    p. ej.: b set-admin-password"; return; }
  case "$1" in -*) _fb "$@"; return ;; esac
  _fa_cmd "$@"
}

# --- Llaves SSH ------------------------------------------------------------------
# Crea N llaves ed25519, cada una con su contraseña, y su bloque Host en
# ~/.ssh/config. La contraseña la pide ssh-keygen sin mostrarla: nunca pasa
# por -N, que la dejaría visible en 'ps'. Nada existente se sobrescribe.
_fa_host_existe() {
  awk -v h="$1" 'tolower($1)=="host" { for (i=2; i<=NF; i++) if ($i==h) f=1 } END { exit !f }' "$2"
}

llaves() {
  local n="${1:-}" i nombre host desc f cfg="$HOME/.ssh/config" x
  local hechas=()
  command -v ssh-keygen >/dev/null 2>&1 || { echo "Falta ssh-keygen (paquete openssh-client)." >&2; return 1; }
  # Sin terminal, ssh-keygen no puede pedir la contraseña y crearía la llave
  # SIN ella, en silencio. Mejor no crear nada.
  if ! { : > /dev/tty; } 2>/dev/null; then
    echo "llaves necesita una terminal para pedir las contraseñas." >&2; return 1
  fi
  [ -n "$n" ] || read -r -p "¿Cuántas llaves quieres crear? " n
  if ! [[ "$n" =~ ^[1-9][0-9]?$ ]]; then echo "Escribe un número entre 1 y 99." >&2; return 2; fi
  mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
  [ -f "$cfg" ] || : > "$cfg"
  chmod 600 "$cfg"
  for (( i = 1; i <= n; i++ )); do
    printf '\n[%d/%d]\n' "$i" "$n"
    while :; do
      read -r -p "  Nombre de la llave (p. ej. core): " nombre
      [[ "$nombre" =~ ^[A-Za-z0-9_-]+$ ]] && break
      echo "  Sólo letras, números, guion y guion bajo."
    done
    while :; do
      read -r -p "  Alias del Host [github-$nombre]: " host
      host="${host:-github-$nombre}"
      [[ "$host" =~ ^[A-Za-z0-9._-]+$ ]] && break
      echo "  Sin espacios: letras, números, punto, guion y guion bajo."
    done
    read -r -p "  Descripción [Repositorio / Cuenta $i]: " desc
    desc="${desc:-Repositorio / Cuenta $i}"
    f="$HOME/.ssh/id_ed25519_$nombre"
    if [ -e "$f" ]; then
      echo "  - La llave $f ya existe: la conservo."
    else
      echo "  Contraseña de la llave (no se muestra; Enter = sin contraseña):"
      if ! ssh-keygen -q -t ed25519 -f "$f" -C "$host"; then
        echo "  X ssh-keygen falló: sigo con la siguiente." >&2; continue
      fi
      echo "  + Llave creada: $f"
    fi
    if _fa_host_existe "$host" "$cfg"; then
      echo "  - El Host $host ya estaba en ~/.ssh/config: no lo duplico."
    else
      printf '\n# %s\nHost %s\n    HostName github.com\n    User git\n    IdentityFile ~/.ssh/id_ed25519_%s\n    IdentitiesOnly yes\n' \
        "$desc" "$host" "$nombre" >> "$cfg"
      echo "  + Host $host añadido a ~/.ssh/config"
    fi
    hechas+=("$host|$f")
  done
  [ ${#hechas[@]} -gt 0 ] || return 1
  echo
  echo "Pega cada llave pública en GitHub: Settings > Deploy keys del repositorio,"
  echo "o SSH keys de la cuenta."
  for x in "${hechas[@]}"; do
    printf '\n  %s\n  ' "${x%%|*}"; cat "${x#*|}.pub"
  done
  echo
  echo "Prueba:  ssh -T git@${hechas[0]%%|*}"
  echo "Usa:     add-app ${hechas[0]%%|*}:org/repo version-15"
  echo "Con contraseña, git la pide en cada descarga. 'ssh-add ${hechas[0]#*|}' la recuerda en esta sesión."
}

# --- Ayuda -------------------------------------------------------------------------
atajos() {
  local s
  if [ -n "${1:-}" ]; then _fa_atajos_filtro "$1"; return; fi
  s="$(_fa_sitio 2>/dev/null)" || s="(ninguno: usa 'sitio <nombre>')"
  printf '\nAtajos de bench   bench: %s   sitio: %s\n\n' "$FRAPPE_BENCH" "$s"
  printf '  %-34s %s\n' \
    "migrate [sitio]"                "bench --site <sitio> migrate" \
    "build [app]"                    "bench build [--app <app>]" \
    "restart"                        "bench restart" \
    "clear-cache [sitio]"            "clear-cache + clear-website-cache" \
    "console [sitio]"                "bench --site <sitio> console" \
    "fdb [sitio]"                    "bench --site <sitio> mariadb" \
    "list-apps [sitio]"              "bench --site <sitio> list-apps" \
    "version"                        "bench version" \
    "backup [sitio]"                 "bench --site <sitio> backup --with-files" \
    "doctor [sitio]"                 "bench --site <sitio> doctor" \
    "maint on|off [sitio]"           "set-maintenance-mode on|off" \
    "scheduler on|off|status [sitio]" "scheduler enable|disable|status" \
    "fwatch"                         "bench watch" \
    "" "" \
    "add-app <enlace> [rama]"        "bench get-app --branch <rama> <enlace>" \
    "install-app [sitio] <app>"      "bench --site <sitio> install-app <app>" \
    "llaves [cantidad]"              "llaves SSH con contraseña + ~/.ssh/config" \
    "" "" \
    "deploy [sitio]"                 "mantenimiento, migrate, build, caché, restart" \
    "logs [web|worker|...]"          "tail -F logs/<proceso>.error.log" \
    "estado"                         "supervisorctl status + doctor" \
    "sitio [nombre]"                 "ver o cambiar el sitio activo" \
    "bcd"                            "cd al bench" \
    "b <comando>"                    "cualquier comando, aunque su nombre esté ocupado"
  printf '\n  Además, cada comando de bench con su mismo nombre (%d):\n' "${#_FA_AUTO[@]}"
  printf '  set-admin-password X  =  bench --site <sitio> set-admin-password X\n'
  printf '  Los de sitio aceptan otro como primer argumento. (!) pide confirmación.\n\n'
  _fa_columnas "${_FA_AUTO[@]}"
  if [ ${#_FA_OCUPADOS[@]} -gt 0 ]; then
    printf '\n  Su nombre ya es un programa del sistema; úsalos con b <nombre>:\n\n'
    _fa_columnas "${_FA_OCUPADOS[@]}"
  fi
  printf '\n  Sin [sitio] se usa el activo. Filtra la lista con: atajos <texto>\n'
  printf '  bench sigue funcionando igual.\n\n'
}

# Nombres en columnas, con (!) en los que piden confirmación.
_fa_columnas() {
  local n
  for n in "$@"; do
    case "$_FA_PELIGRO" in *" $n "*) printf '%s (!)\n' "$n" ;; *) printf '%s\n' "$n" ;; esac
  done | if command -v column >/dev/null 2>&1; then
    column -c "$(( ${COLUMNS:-100} - 2 ))" | expand | sed 's/^/  /'
  else
    sed 's/^/  /'
  fi
}

# 'atajos <texto>': sólo los comandos cuyo nombre contiene ese texto.
_FA_PROPIOS=" migrate build restart clear-cache console fdb list-apps version backup doctor maint scheduler fwatch add-app install-app llaves deploy logs estado sitio bcd b atajos "
_fa_atajos_filtro() {
  local n hay=0
  for n in $_FA_PROPIOS; do
    case "$n" in *"$1"*) hay=1; printf '  %-28s atajo propio (la tabla de: atajos)\n' "$n" ;; esac
  done
  for n in "${_FA_AUTO[@]}" "${_FA_OCUPADOS[@]}"; do
    case "$n" in *"$1"*) ;; *) continue ;; esac
    hay=1
    case " ${_FA_OCUPADOS[*]} " in
      *" $n "*) printf '  %-28s b %s   (el nombre es un programa del sistema)\n' "$n" "$n" ;;
      *) case "$_FA_SIN_SITIO" in
           *" $n "*) printf '  %-28s bench %s' "$n" "$n" ;;
           *)        printf '  %-28s bench --site <sitio> %s' "$n" "$n" ;;
         esac
         case "$_FA_PELIGRO" in *" $n "*) printf '   (!) pide confirmación' ;; esac
         printf '\n' ;;
    esac
  done
  [ "$hay" -eq 1 ] || echo "  Ningún comando contiene «$1»."
}

# --- Un atajo por cada comando de bench -------------------------------------------
# Con el mismo nombre, para todo comando que no tenga ya un atajo propio. Si el
# nombre ya existe (un programa del sistema, un alias o una función tuya), no
# se toca: se llega al comando con 'b <nombre>'. Al recargar ~/.bashrc se
# rehacen desde cero, así que la lista siempre refleja el estado real.
for _fa_n in ${_FA_AUTO[@]+"${_FA_AUTO[@]}"}; do unset -f "$_fa_n"; done
_FA_AUTO=(); _FA_OCUPADOS=()
for _fa_n in $_FA_SIN_SITIO $_FA_CON_SITIO; do
  case "$_FA_NO_AUTO" in *" $_fa_n "*) continue ;; esac
  if type -t "$_fa_n" >/dev/null 2>&1; then
    declare -F "$_fa_n" >/dev/null 2>&1 || _FA_OCUPADOS+=("$_fa_n")
    continue
  fi
  eval "${_fa_n}() { _fa_cmd ${_fa_n} \"\$@\"; }"
  _FA_AUTO+=("$_fa_n")
done
[ ${#_FA_AUTO[@]} -gt 0 ] && mapfile -t _FA_AUTO < <(printf '%s\n' "${_FA_AUTO[@]}" | LC_ALL=C sort)
unset _fa_n

# Atajos propios, que frappe-setup.sh nunca toca.
# shellcheck source=/dev/null
[ -f "$HOME/.frappe-atajos.local.sh" ] && . "$HOME/.frappe-atajos.local.sh"
:
FRAPPE_ATAJOS_EOF
}

# instalar_atajos <usuario> <home>
# Escribe ~/.frappe-atajos.sh y el bloque de ~/.bashrc. Idempotente. No usa
# say ni ok: quien la llama decide dónde informar, con ATAJOS_ARCHIVO y
# ATAJOS_BLOQUE. Llámala SIEMPRE dentro de un 'if': un fallo aquí nunca debe
# disparar el trap ERR ni detener un despliegue que ya funciona.
instalar_atajos() {
  local u="$1" home="$2" tmp dest rc
  ATAJOS_ARCHIVO=""; ATAJOS_BLOQUE=""
  [[ -n "$u" && -n "$home" && -d "$home" ]] || return 1
  dest="${home}/.frappe-atajos.sh"
  rc="${home}/.bashrc"

  tmp="$(mktemp)" || return 1
  if ! atajos_contenido > "$tmp"; then rm -f "$tmp"; return 1; fi
  if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
    ATAJOS_ARCHIVO="ya estaban al día"
  else
    if [[ -f "$dest" ]]; then
      cp -p "$dest" "${dest}.bak" || { rm -f "$tmp"; return 1; }
      ATAJOS_ARCHIVO="actualizados (la versión anterior queda en ~/.frappe-atajos.sh.bak)"
    else
      ATAJOS_ARCHIVO="instalados"
    fi
    if ! cp "$tmp" "$dest"; then rm -f "$tmp"; return 1; fi
    chmod 644 "$dest"
    chown "${u}:" "$dest" 2>/dev/null || true
  fi
  rm -f "$tmp"

  if grep -q 'FRAPPE-ATAJOS' "$rc" 2>/dev/null; then
    ATAJOS_BLOQUE="ya estaba"
  else
    if [[ ! -f "$rc" ]]; then
      : > "$rc" || return 1
      chown "${u}:" "$rc" 2>/dev/null || true
    fi
    cat >> "$rc" <<'FRAPPE_ATAJOS_RC' || return 1

# --- FRAPPE-ATAJOS (escribe 'atajos' para ver la lista) ---
export FRAPPE_BENCH="$HOME/frappe-bench"
# export FRAPPE_SITE="mi.sitio"   # opcional; si no, se usa el de 'bench use'
[ -f "$HOME/.frappe-atajos.sh" ] && . "$HOME/.frappe-atajos.sh"
# --- /FRAPPE-ATAJOS ---
FRAPPE_ATAJOS_RC
    ATAJOS_BLOQUE="añadido"
  fi
  return 0
}

# Versión interactiva, para '--atajos' y la opción 5 del menú.
ejecutar_atajos() {
  say "\n${BOLD}  ATAJOS DE BENCH${NC}\n\n"
  if ! detectar_instalacion; then
    say "    ${RED}[FALLA]${NC} No encontré ninguna instalación de Frappe en ${HOMEBASE}.\n"
    say "    Los atajos se añaden al usuario dueño del bench: instala primero.\n\n"
    return 1
  fi
  local home activo
  home="$(dirname "$BENCH_DETECTADO")"
  if [[ -z "$BC_PREFIX" && "${EUID}" -ne 0 && "$(id -un)" != "$USER_DETECTADO" ]]; then
    say "    ${RED}[FALLA]${NC} El bench es de '${USER_DETECTADO}'. Ejecútalo como root\n"
    say "    (sudo -i) o como ${USER_DETECTADO}.\n\n"
    return 1
  fi
  if ! instalar_atajos "$USER_DETECTADO" "$home"; then
    say "    ${RED}[FALLA]${NC} No pude escribir los atajos en ${home}.\n\n"
    return 1
  fi
  # [v16.0.13] Mismo orden que _fa_sitio: 'bench use' guarda el sitio como
  # default_site en common_site_config.json (Frappe 15/16), no en
  # currentsite.txt. Leer sólo currentsite.txt daba "sin sitio activo".
  local nsitios=0 sd
  activo="$(grep -oP '"default_site"\s*:\s*"\K[^"]+' \
    "${BENCH_DETECTADO}/sites/common_site_config.json" 2>/dev/null | head -n 1 || true)"
  [[ -n "$activo" ]] || \
    activo="$(head -n 1 "${BENCH_DETECTADO}/sites/currentsite.txt" 2>/dev/null | tr -d '[:space:]' || true)"
  for sd in "${BENCH_DETECTADO}"/sites/*/; do
    [[ -f "${sd}site_config.json" ]] && nsitios=$((nsitios + 1))
  done
  say "    ${GREEN}[ OK ]${NC} Usuario ${USER_DETECTADO}  ·  bench ${BENCH_DETECTADO}\n"
  say "    ${GREEN}[ OK ]${NC} ~/.frappe-atajos.sh: ${ATAJOS_ARCHIVO}.\n"
  say "    ${GREEN}[ OK ]${NC} ~/.bashrc: bloque FRAPPE-ATAJOS ${ATAJOS_BLOQUE}.\n"
  if [[ -n "$activo" ]]; then
    say "    ${GREEN}[ OK ]${NC} Sitio activo: ${activo}\n\n"
  elif (( nsitios == 1 )); then
    say "    ${GREEN}[ OK ]${NC} Sitio activo: ${SITIO_DETECTADO} (el único del bench)\n\n"
  else
    say "    ${YELLOW}[AVISO]${NC} Sin sitio activo. Como ${USER_DETECTADO}: sitio ${SITIO_DETECTADO:-<nombre>}\n\n"
  fi
  say "  Se activan en la próxima sesión de ${USER_DETECTADO}, o ya mismo con: ${BOLD}source ~/.bashrc${NC}\n"
  say "  Escribe ${BOLD}atajos${NC} para ver la lista. bench sigue funcionando igual.\n\n"
  say "    migrate · build · restart · clear-cache · console · install-app <app>\n"
  say "    add-app <enlace> [rama] · deploy · logs · sitio · llaves · b <comando>\n"
  say "    y cada comando de bench con su mismo nombre: set-admin-password, run-patch...\n\n"
  return 0
}

# =============================================================================
#  HTTPS
#  [H1] El certificado se declara en site_config.json (ssl_certificate y
#  ssl_certificate_key). 'bench setup nginx' lo lee y genera el 443 con SSL,
#  la redirección 301 del 80 y la cabecera HSTS, PERO sólo en modo
#  dns_multitenant: en el modo por puertos (el de una instalación nueva)
#  ignora el certificado sin avisar. Por eso se activa junto con HTTPS y se
#  devuelve a como estaba al volver a HTTP. Así el certificado sobrevive a
#  'bench setup nginx', a 'setup production' y a '--reparar': nada de lo que
#  hace este bloque se pierde cuando se regenera la configuración.
#
#  Dos tipos de certificado:
#   · Let's Encrypt: certbot --webroot. Frappe ya sirve sites/<sitio>/public
#     en la raíz del dominio, así que no hay que parar Nginx ni editar su
#     configuración. No se usa 'bench setup lets-encrypt': pide confirmación
#     interactiva, para Nginx y mete un cron en root.
#   · Autofirmado: openssl, 825 días (el tope que aceptan Apple y los
#     navegadores), en ${ETC}/ssl/bashcore/<sitio>/.
#
#  Las funciones que cambian algo corren en un SUBSHELL con 'set +e' y sin
#  trap ERR: un fallo aquí nunca tumba la instalación ni el menú. Y Nginx
#  nunca queda caído: si 'nginx -t' falla, se restaura lo anterior.
# =============================================================================
HTTPS_DIR="${ETC}/ssl/bashcore"
HTTPS_LOG="${VARDIR}/log/bashcore-https.log"
HTTPS_DIAS_AUTOFIRMADO=825

# Mensajes: a la pantalla (say) y al log (stdout) a la vez.
_h_ok()  { say "    ${GREEN}[ OK ]${NC} $*\n";   echo "  [ OK ] $*"; }
_h_bad() { say "    ${RED}[FALLA]${NC} $*\n";    echo "  [FALLA] $*"; }
_h_act() { say "    ${BOLD}[HECHO]${NC} $*\n";   echo "  [HECHO] $*"; }
_h_inf() { say "    ${BLUE}[INFO]${NC} $*\n";    echo "  [INFO] $*"; }
_h_wrn() { say "    ${YELLOW}[AVISO]${NC} $*\n"; echo "  [AVISO] $*"; }

# Valor de una clave de un JSON plano, o vacío. Nunca falla.
_https_json_get() {   # archivo · clave
  python3 -c 'import json, sys
try:
    v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2])
    print(v if v is not None else "")
except Exception:
    pass' "$1" "$2" 2>/dev/null || true
}

# Pone o quita una clave conservando dueño y permisos. El reemplazo es
# atómico: site_config.json lleva la contraseña de la base de datos y un
# archivo a medio escribir dejaría el sitio sin arrancar.
_https_json_editar() {   # archivo · set|del · clave · [valor]
  python3 - "$@" <<'PYHJSON'
import json, os, sys
ruta, op, clave = sys.argv[1], sys.argv[2], sys.argv[3]
with open(ruta, encoding="utf-8") as f:
    cfg = json.load(f)
if op == "set":
    cfg[clave] = sys.argv[4]
else:
    cfg.pop(clave, None)
st = os.stat(ruta)
tmp = ruta + ".tmp-bashcore"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=1, sort_keys=True)
    f.write("\n")
os.chmod(tmp, st.st_mode & 0o7777)
os.chown(tmp, st.st_uid, st.st_gid)
os.replace(tmp, ruta)
PYHJSON
}

# [I1] Declara las IP como dominios del sitio con el certificado dado, igual
# que 'bench setup add-domain'. Antes quita las IP que apuntaban al
# certificado anterior: así cambiar de certificado las actualiza, y volver a
# HTTP (sin certificado) las retira. Escribe sólo si algo cambia, con el
# mismo reemplazo atómico que _https_json_editar. Imprime 'ip X' por cada
# IP declarada y 'ajena X' por cada una que ya es de otro sitio del bench.
_https_dominios_ip() {   # site_config.json · cert anterior · cert · clave · ip...
  python3 - "$@" <<'PYHIPS'
import glob, ipaddress, json, os, sys

ruta, crt_ant, crt, key = sys.argv[1:5]
ips = sys.argv[5:]

def nombre(d):
    return d.get("domain", "") if isinstance(d, dict) else str(d)

def es_ip(texto):
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False

def de_este_sitio(d):
    return (isinstance(d, dict) and crt_ant and es_ip(nombre(d))
            and d.get("ssl_certificate") == crt_ant)

with open(ruta, encoding="utf-8") as f:
    cfg = json.load(f)
antes = cfg.get("domains") or []

# La misma IP en dos sitios duplica la clave del 'map' de Nginx y
# 'nginx -t' falla: la que ya es de otro sitio se respeta.
ajenas = set()
sitios = os.path.dirname(os.path.dirname(os.path.realpath(ruta)))
for otro in glob.glob(os.path.join(sitios, "*", "site_config.json")):
    if os.path.realpath(otro) == os.path.realpath(ruta):
        continue
    try:
        with open(otro, encoding="utf-8") as f:
            ajenas.update(nombre(d) for d in json.load(f).get("domains") or [])
    except Exception:
        pass

nuevas = [ip for ip in ips if ip not in ajenas] if crt else []
despues = [d for d in antes if nombre(d) not in nuevas and not de_este_sitio(d)]
despues += [{"domain": ip, "ssl_certificate": crt, "ssl_certificate_key": key}
            for ip in nuevas]
for ip in nuevas:
    print("ip", ip)
for ip in (ips if crt else []):
    if ip in ajenas:
        print("ajena", ip)

if despues == antes:
    sys.exit(0)
if despues:
    cfg["domains"] = despues
else:
    cfg.pop("domains", None)
st = os.stat(ruta)
tmp = ruta + ".tmp-bashcore"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=1, sort_keys=True)
    f.write("\n")
os.chmod(tmp, st.st_mode & 0o7777)
os.chown(tmp, st.st_uid, st.st_gid)
os.replace(tmp, ruta)
PYHIPS
}

# Rutas del certificado que declara el sitio. Vacías = el sitio va por HTTP.
https_rutas() {   # bench · sitio
  local cfg="$1/sites/$2/site_config.json"
  HTTPS_CRT="$(_https_json_get "$cfg" ssl_certificate)"
  HTTPS_KEY="$(_https_json_get "$cfg" ssl_certificate_key)"
  return 0
}

# Tipo, vencimiento y huella de un certificado. El tipo sale de la ruta, así
# que se conoce aunque el archivo ya no exista (es justo lo que --reparar
# necesita saber para regenerarlo).
https_cert_info() {   # ruta del certificado
  local crt="$1" fin s
  HTTPS_TIPO="otro"; HTTPS_EXISTE=0; HTTPS_VENCE=""; HTTPS_DIAS=0; HTTPS_HUELLA=""
  case "$crt" in
    */letsencrypt/*)    HTTPS_TIPO="letsencrypt" ;;
    "${HTTPS_DIR}"/*)   HTTPS_TIPO="autofirmado" ;;
  esac
  [[ -n "$crt" && -r "$crt" ]] || return 0
  HTTPS_EXISTE=1
  fin="$(openssl x509 -in "$crt" -noout -enddate 2>/dev/null || true)"
  fin="${fin#notAfter=}"
  if [[ -n "$fin" ]] && s="$(date -d "$fin" +%s 2>/dev/null)"; then
    HTTPS_VENCE="$(date -d "$fin" +%F 2>/dev/null || true)"
    HTTPS_DIAS=$(( (s - $(date +%s)) / 86400 ))
  fi
  HTTPS_HUELLA="$(openssl x509 -in "$crt" -noout -fingerprint -sha256 2>/dev/null || true)"
  HTTPS_HUELLA="${HTTPS_HUELLA#*=}"
  return 0
}

# Código de respuesta del sitio por cada puerto, sin depender del DNS.
https_codigo_http() {   # sitio
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -H "Host: $1" http://127.0.0.1/ 2>/dev/null || true)"
  c="${c:0:3}"; printf '%s' "${c:-000}"
}
https_codigo_https() {   # sitio
  local c
  c="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 --resolve "$1:443:127.0.0.1" "https://$1/" 2>/dev/null || true)"
  c="${c:0:3}"; printf '%s' "${c:-000}"
}
# [I2] Igual que entrar desde un navegador por https://<IP>/. Sin la IP
# declarada, Frappe responde 404 'does not exist'.
https_codigo_ip() {   # ip
  local c
  c="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 -H "Host: $1" https://127.0.0.1/ 2>/dev/null || true)"
  c="${c:0:3}"; printf '%s' "${c:-000}"
}

# [I1] IPv4 del servidor, una por línea. Se omiten los puentes de
# contenedores (docker, incus, libvirt...): nadie entra al sitio por ellos.
https_ips_servidor() {
  ip -4 -o addr show scope global 2>/dev/null \
    | awk '$2 !~ /^(docker|br-|veth|virbr|lxcbr|lxdbr|incusbr|cni|flannel)/ {
             sub(/\/.*/, "", $4); print $4 }' \
    | sort -u
}

# Let's Encrypt sólo emite para nombres públicos. Se descarta antes lo que
# seguro fallaría: sin punto, una IP o un dominio reservado para redes locales.
_https_nombre_publico() {   # sitio
  local s="$1"
  [[ "$s" == *.* ]] || return 1
  [[ "$s" =~ ^[0-9.]+$ ]] && return 1
  case "${s##*.}" in
    local|localhost|localdomain|lan|home|internal|intranet|corp|test|example|invalid|arpa) return 1 ;;
  esac
  return 0
}

# Genera el autofirmado, o reutiliza el que hay si le quedan más de 30 días
# y no se pide uno nuevo. Silenciosa: quien la llama decide qué decir.
# La configuración de openssl va en un archivo propio para no heredar los
# valores por defecto de cada versión (en la 3.0, -addext choca con el
# 'CA:true' de v3_ca).
_https_autofirmado() {   # sitio · forzar (0|1)
  local s="$1" d="${HTTPS_DIR}/$1" cnf rc
  HTTPS_REUSADO=0
  if [[ "${2:-0}" != 1 && -s "$d/fullchain.pem" && -s "$d/privkey.pem" ]] \
     && openssl x509 -in "$d/fullchain.pem" -noout -checkend $(( 30 * 86400 )) >/dev/null 2>&1; then
    HTTPS_REUSADO=1
    return 0
  fi
  mkdir -p "$d" || return 1
  chmod 700 "$HTTPS_DIR" "$d"
  cnf="$d/.openssl.cnf"
  cat > "$cnf" <<HSSLCNF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = ${s}
[v3]
subjectAltName = DNS:${s}
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
HSSLCNF
  # openssl pinta su progreso en stderr: en '--reparar' saldría en pantalla.
  # Se guarda aparte y sólo se muestra si falla.
  ( umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$HTTPS_DIAS_AUTOFIRMADO" \
      -config "$cnf" -keyout "$d/.nuevo.key" -out "$d/.nuevo.crt" >/dev/null 2>"$d/.openssl.err" )
  rc=$?
  rm -f "$cnf"
  if (( rc != 0 )) || [[ ! -s "$d/.nuevo.crt" || ! -s "$d/.nuevo.key" ]]; then
    cat "$d/.openssl.err" 2>/dev/null
    rm -f "$d/.nuevo.crt" "$d/.nuevo.key" "$d/.openssl.err"
    return 1
  fi
  rm -f "$d/.openssl.err"
  chmod 644 "$d/.nuevo.crt"; chmod 600 "$d/.nuevo.key"
  mv -f "$d/.nuevo.crt" "$d/fullchain.pem"
  mv -f "$d/.nuevo.key" "$d/privkey.pem"
  return 0
}

# ¿Sirve Nginx un archivo puesto en sites/<sitio>/public/.well-known/? Es lo
# mismo que Let's Encrypt pedirá desde fuera: si falla aquí, fallará allí, y
# es mejor saberlo sin gastar un intento (hay un límite por hora).
_https_webroot_ok() {   # bench · sitio · usuario
  local pub="$1/sites/$2/public" tok="bashcore-${RANDOM}${RANDOM}" cuerpo
  mkdir -p "$pub/.well-known/acme-challenge" || return 1
  chown -R "$3:$3" "$pub/.well-known" 2>/dev/null
  chmod 755 "$pub/.well-known" "$pub/.well-known/acme-challenge" 2>/dev/null
  printf '%s' "$tok" > "$pub/.well-known/acme-challenge/$tok"
  chmod 644 "$pub/.well-known/acme-challenge/$tok"
  # -L: con HTTPS ya activo el 80 redirige; Let's Encrypt sigue la redirección.
  cuerpo="$(curl -skL --max-time 15 --resolve "$2:80:127.0.0.1" --resolve "$2:443:127.0.0.1" \
    "http://$2/.well-known/acme-challenge/$tok" 2>/dev/null || true)"
  rm -f "$pub/.well-known/acme-challenge/$tok"
  [[ "$cuerpo" == "$tok" ]]
}

# Pide el certificado a Let's Encrypt. BC_LE_STAGING=1 usa el entorno de
# pruebas (certificado NO válido en navegadores, pero sin gastar el límite
# de 5 certificados iguales por semana).
_https_certbot() {   # bench · sitio · correo
  local bd="$1" st="$2" correo="${3:-}" out rc
  if ! command -v certbot >/dev/null 2>&1; then
    _h_inf "Instalando certbot..."
    if ! apt_do install -y certbot; then
      _h_bad "No se pudo instalar certbot."
      return 1
    fi
    mkdir -p "$HTTPS_DIR" && chmod 700 "$HTTPS_DIR"
    : > "${HTTPS_DIR}/.certbot-por-bashcore"   # la desinstalación lo quitará
  fi
  local -a args=(certonly --webroot -w "${bd}/sites/${st}/public" -d "$st"
                 --cert-name "$st" --non-interactive --agree-tos --keep-until-expiring
                 --deploy-hook "systemctl reload nginx")
  if [[ -n "$correo" ]]; then args+=(--email "$correo")
  else args+=(--register-unsafely-without-email); fi
  if [[ "${BC_LE_STAGING:-0}" == 1 ]]; then
    args+=(--test-cert)
    _h_wrn "BC_LE_STAGING=1: certificado de PRUEBA, los navegadores no lo aceptan."
  fi
  _h_inf "Pidiendo el certificado a Let's Encrypt para ${st}..."
  out="$(mktemp)"
  certbot "${args[@]}" >"$out" 2>&1 </dev/null
  rc=$?
  cat "$out"
  if (( rc != 0 )); then
    _h_bad "Let's Encrypt no emitió el certificado para ${st}:"
    { grep -E 'Detail:|Type:|Hint:|[Ee]rror' "$out" || tail -n 5 "$out"; } \
      | head -n 8 | while IFS= read -r l; do say "        ${l}\n"; done
    say "      Lo habitual: el DNS de ${st} no apunta a la IP pública de este\n"
    say "      servidor, o el puerto 80 no llega desde internet (firewall, NAT o\n"
    say "      reenvío de puertos en Proxmox). Detalle completo: ${HTTPS_LOG}\n"
    rm -f "$out"
    return 1
  fi
  rm -f "$out"
  # El paquete de Ubuntu trae certbot.timer: renueva dos veces al día lo que
  # esté a menos de 30 días de vencer, y el deploy-hook recarga Nginx.
  systemctl enable --now certbot.timer >/dev/null 2>&1 || true
  return 0
}

# Socket.io valida cada conexión llamando al propio sitio. Sin
# 'webserver_host' lo hace por la URL pública (https://sitio): con un
# autofirmado Node rechaza el certificado y el tiempo real deja de funcionar.
# Con 'webserver_host' habla directo con gunicorn en 127.0.0.1. Frappe 15 y
# 16 lo admiten y envían X-Frappe-Site-Name, así que el sitio no se confunde.
_https_socketio_directo() {   # bench
  local ccfg="$1/sites/common_site_config.json" p
  [[ -f "$ccfg" ]] || return 0
  [[ -n "$(_https_json_get "$ccfg" webserver_host)" ]] && return 0
  _https_json_editar "$ccfg" set webserver_host 127.0.0.1 || return 1
  for p in $(supervisorctl status 2>/dev/null | awk '/node-socketio/ {print $1}'); do
    supervisorctl restart "$p" >/dev/null 2>&1
  done
  _h_act "Socket.io valida las sesiones por 127.0.0.1 (webserver_host)."
  return 0
}

# [I1] Declara (o, sin certificado, retira) las IP del servidor. Un fallo
# aquí no detiene HTTPS: el sitio sigue entrando por su nombre.
_https_ips_aplicar() {   # site_config.json · cert anterior · [cert · clave]
  local salida tipo ip
  local -a ips
  mapfile -t ips < <(https_ips_servidor)
  if ! salida="$(_https_dominios_ip "$1" "$2" "${3:-}" "${4:-}" "${ips[@]}")"; then
    _h_wrn "No se pudo declarar la IP del servidor: se entra por el nombre del sitio."
    return 0
  fi
  while read -r tipo ip; do
    case "$tipo" in
      ip)    _h_act "También se entra por https://${ip}/ (IP del servidor)." ;;
      ajena) _h_inf "La IP ${ip} ya es de otro sitio de este bench: no se toca." ;;
    esac
  done <<< "$salida"
  return 0
}

# Aplica un modo al sitio: letsencrypt, autofirmado o http (quitar HTTPS).
# Devuelve 0 si quedó aplicado. Si algo falla, el sitio queda como estaba.
https_activar() (   # modo · bench · sitio · usuario · [correo] · [forzar]
  set +e
  trap - ERR
  local modo="$1" bd="$2" st="$3" ud="$4" correo="${5:-}" forzar="${6:-0}"
  local cfg="$2/sites/$3/site_config.json" ngx="$2/config/nginx.conf"
  local ccfg="$2/sites/common_site_config.json"
  local marca_dns="${HTTPS_DIR}/$3/.dns_multitenant-por-bashcore"
  local crt="" key="" hn dns cod_s cod_h marca_nueva=0 quitar_marca=0
  local crt_ant ip
  echo "### bashcore https: modo ${modo} para ${st} · $(date -Is) ###"

  if [[ ! -f "$cfg" ]]; then
    _h_bad "No existe ${cfg}."
    exit 1
  fi

  # 1. El certificado.
  case "$modo" in
    autofirmado)
      if ! _https_autofirmado "$st" "$forzar"; then
        _h_bad "openssl no pudo generar el certificado autofirmado."
        exit 1
      fi
      crt="${HTTPS_DIR}/${st}/fullchain.pem"; key="${HTTPS_DIR}/${st}/privkey.pem"
      https_cert_info "$crt"
      if (( HTTPS_REUSADO )); then
        _h_ok "Se reutiliza el autofirmado existente (vence el ${HTTPS_VENCE})."
      else
        _h_act "Certificado autofirmado generado: ${HTTPS_DIAS_AUTOFIRMADO} días."
      fi
      ;;
    letsencrypt)
      if ! _https_nombre_publico "$st"; then
        _h_bad "'${st}' no es un dominio público: Let's Encrypt no emite para él."
        _h_inf "Usa el autofirmado, o un nombre de sitio con dominio real."
        exit 1
      fi
      if ! _https_webroot_ok "$bd" "$st" "$ud"; then
        _h_bad "Nginx no sirve ${st}/.well-known/acme-challenge/ en este servidor."
        _h_inf "Let's Encrypt tampoco podría leerlo. Revisa: bash $0 --reparar"
        exit 1
      fi
      _https_certbot "$bd" "$st" "$correo" || exit 1
      crt="${ETC}/letsencrypt/live/${st}/fullchain.pem"
      key="${ETC}/letsencrypt/live/${st}/privkey.pem"
      https_cert_info "$crt"
      _h_act "Certificado de Let's Encrypt listo (vence el ${HTTPS_VENCE}; se renueva solo)."
      ;;
    http) ;;
    *) _h_bad "Modo desconocido: ${modo}"; exit 1 ;;
  esac

  # 2. Copia de lo que se va a tocar, para poder volver atrás.
  cp -p "$cfg" "${cfg}.antes-https"
  cp -p "$ccfg" "${ccfg}.antes-https"
  [[ -f "$ngx" ]] && cp -p "$ngx" "${ngx}.antes-https"
  _https_restaurar() {
    mv -f "${cfg}.antes-https" "$cfg"
    mv -f "${ccfg}.antes-https" "$ccfg"
    [[ -f "${ngx}.antes-https" ]] && mv -f "${ngx}.antes-https" "$ngx"
    (( marca_nueva )) && rm -f "$marca_dns"
    nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1
  }

  # 3. site_config.json. host_name hace que Frappe genere enlaces https en
  # correos y PDF. Uno personalizado (otro dominio) no se toca.
  hn="$(_https_json_get "$cfg" host_name)"
  crt_ant="$(_https_json_get "$cfg" ssl_certificate)"   # [I1]
  if [[ -n "$crt" ]]; then
    if ! { _https_json_editar "$cfg" set ssl_certificate "$crt" \
           && _https_json_editar "$cfg" set ssl_certificate_key "$key"; }; then
      _h_bad "No se pudo escribir ${cfg}."
      _https_restaurar; exit 1
    fi
    if [[ -z "$hn" || "$hn" == "http://${st}" ]]; then
      _https_json_editar "$cfg" set host_name "https://${st}"
    elif [[ "$hn" != "https://${st}" ]]; then
      _h_inf "host_name personalizado (${hn}): no se toca."
    fi
    # bench sólo genera el 443 en modo dns_multitenant. En el modo por
    # puertos, el de una instalación nueva, ignora el certificado SIN AVISAR
    # y deja el sitio en el 80. Se activa y se deja una marca para poder
    # devolverlo a como estaba al volver a HTTP.
    dns="$(_https_json_get "$ccfg" dns_multitenant)"
    if [[ "$dns" != "True" && "$dns" != "1" ]]; then
      if ! su - "$ud" -c "cd $(sh_quote "$bd") && bench config dns_multitenant on"; then
        _h_bad "No se pudo activar dns_multitenant en el bench."
        _https_restaurar; exit 1
      fi
      mkdir -p "${HTTPS_DIR}/${st}" && chmod 700 "$HTTPS_DIR" "${HTTPS_DIR}/${st}"
      : > "$marca_dns"; marca_nueva=1
      _h_act "Nginx enruta por nombre (dns_multitenant)."
    fi
    _https_socketio_directo "$bd"
    _https_ips_aplicar "$cfg" "$crt_ant" "$crt" "$key"   # [I1]
  else
    _https_json_editar "$cfg" del ssl_certificate
    _https_json_editar "$cfg" del ssl_certificate_key
    [[ "$hn" == "https://${st}" ]] && _https_json_editar "$cfg" del host_name
    _https_ips_aplicar "$cfg" "$crt_ant"   # [I1]
    # dns_multitenant vuelve a como estaba, sólo si lo activó este script.
    if [[ -f "$marca_dns" ]]; then
      if su - "$ud" -c "cd $(sh_quote "$bd") && bench config dns_multitenant off"; then
        quitar_marca=1
      else
        _h_wrn "No se pudo desactivar dns_multitenant; el sitio funciona igual por nombre."
      fi
    fi
  fi

  # 4. Nginx: bench regenera su configuración a partir de site_config.json.
  su - "$ud" -c "cd $(sh_quote "$bd") && bench setup nginx --yes"
  [[ -f "$ngx" ]] && ln -sf "$ngx" "${ETC}/nginx/conf.d/frappe-bench.conf"
  if ! nginx -t; then
    _h_bad "La configuración nueva de Nginx no es válida: se restaura la anterior."
    { nginx -t 2>&1 || true; } | tail -n 3 | while IFS= read -r l; do say "        ${l}\n"; done
    _https_restaurar; exit 1
  fi
  systemctl reload nginx || systemctl restart nginx
  rm -f "${cfg}.antes-https" "${ccfg}.antes-https" "${ngx}.antes-https"
  (( quitar_marca )) && rm -f "$marca_dns"

  # 5. Firewall local: la Fase 1 ya abre el 443; esto cubre servidores
  # donde UFW se activó después.
  if [[ -n "$crt" ]] && command -v ufw >/dev/null 2>&1 \
     && ufw status 2>/dev/null | grep -q "Status: active" \
     && ! ufw status 2>/dev/null | grep -qE '^443(/tcp)?[[:space:]]'; then
    ufw allow 443/tcp >/dev/null 2>&1 && _h_act "UFW: abierto el puerto 443."
  fi

  # 6. Comprobación con peticiones reales.
  sleep 2
  cod_h="$(https_codigo_http "$st")"
  if [[ -n "$crt" ]]; then
    cod_s="$(https_codigo_https "$st")"
    if [[ "$cod_s" =~ ^(200|302|303)$ ]]; then
      _h_ok "https://${st}/ responde (${cod_s})."
    else
      _h_wrn "https://${st}/ devolvió ${cod_s}. Revisa: supervisorctl status"
    fi
    if [[ "$cod_h" == 301 ]]; then
      _h_ok "http://${st}/ redirige a HTTPS (301)."
    else
      _h_wrn "http://${st}/ devolvió ${cod_h} en vez de 301."
    fi
    while read -r ip; do   # [I2]
      [[ -n "$ip" ]] || continue
      cod_s="$(https_codigo_ip "$ip")"
      if [[ "$cod_s" =~ ^(200|302|303)$ ]]; then
        _h_ok "https://${ip}/ responde (${cod_s})."
      else
        _h_wrn "https://${ip}/ devolvió ${cod_s}: por la IP no se llega al sitio."
      fi
    done < <(https_ips_servidor)
  elif [[ "$cod_h" =~ ^(200|302|303)$ ]]; then
    _h_ok "http://${st}/ responde (${cod_h})."
  else
    _h_wrn "http://${st}/ devolvió ${cod_h}. Revisa: supervisorctl status"
  fi
  exit 0
)

# Estado actual en pantalla: tipo, vencimiento y respuesta de cada puerto.
https_estado() {   # bench · sitio
  local h s t timer
  https_rutas "$1" "$2"
  h="$(https_codigo_http "$2")"
  if [[ -z "$HTTPS_CRT" ]]; then
    say "  Acceso actual : ${BOLD}HTTP${NC}, sin certificado   (http://$2/ → ${h})\n"
    return 0
  fi
  https_cert_info "$HTTPS_CRT"
  s="$(https_codigo_https "$2")"
  case "$HTTPS_TIPO" in
    letsencrypt) t="Let's Encrypt" ;;
    autofirmado) t="autofirmado" ;;
    *)           t="certificado propio" ;;
  esac
  say "  Acceso actual : ${BOLD}HTTPS${NC} · ${t}   (https → ${s} · http → ${h})\n"
  if (( ! HTTPS_EXISTE )); then
    say "  ${RED}${BOLD}No existe ${HTTPS_CRT}:${NC}${RED} Nginx no podrá arrancar.${NC}\n"
    say "  ${RED}Vuelve a activar HTTPS (opción 1 o 2) o quítalo (opción 3).${NC}\n"
    return 0
  fi
  if (( HTTPS_DIAS < 0 )); then
    say "  Vencimiento   : ${RED}${BOLD}VENCIDO${NC} el ${HTTPS_VENCE}\n"
  else
    say "  Vencimiento   : ${HTTPS_VENCE}  (quedan ${HTTPS_DIAS} días)\n"
  fi
  if [[ "$HTTPS_TIPO" == letsencrypt ]]; then
    timer="$(systemctl is-enabled certbot.timer 2>/dev/null || true)"
    say "  Renovación    : automática (certbot.timer: ${timer:-no existe})\n"
  elif [[ "$HTTPS_TIPO" == autofirmado ]]; then
    say "  Huella SHA-256: ${HTTPS_HUELLA}\n"
    say "  Certificado   : ${HTTPS_CRT}\n"
  fi
  return 0
}

# Menú de '--https' y de la opción 6. En subshell: 'set +e' y el trap ERR
# retirado no se filtran al menú principal ni a una instalación posterior.
https_menu() (
  set +e
  trap - ERR
  mkdir -p "$(dirname "$HTTPS_LOG")"
  touch "$HTTPS_LOG"; chmod 600 "$HTTPS_LOG"
  exec >>"$HTTPS_LOG" 2>&1
  local BD UD ST op correo forzar
  if ! detectar_instalacion || [[ -z "$SITIO_DETECTADO" ]]; then
    say "\n  ${RED}No encontré ninguna instalación de Frappe con un sitio en ${HOMEBASE}.${NC}\n"
    say "  Instala primero (opción 1 del menú).\n\n"
    exit 1
  fi
  BD="$BENCH_DETECTADO"; UD="$USER_DETECTADO"; ST="$SITIO_DETECTADO"
  while :; do
    pantalla "HTTPS del sitio ${ST}"
    https_estado "$BD" "$ST"
    say "\n  ${BOLD}¿Qué quieres hacer?${NC}\n\n"
    say "    ${BOLD}1${NC}) HTTPS con Let's Encrypt · certificado válido; requiere dominio público\n"
    say "    ${BOLD}2${NC}) HTTPS autofirmado       · sin dominio público; el navegador avisa\n"
    say "    ${BOLD}3${NC}) Volver a HTTP           · quita el certificado del sitio\n"
    say "    ${BOLD}0${NC}) Volver\n\n  > "
    read -r op || op=0
    case "$(trim "$op")" in
      1)
        if ! _https_nombre_publico "$ST"; then
          say "\n  ${RED}'${ST}' no es un dominio público: Let's Encrypt no emite para él.${NC}\n"
          say "  Usa el autofirmado (opción 2).\n"
        else
          say "\n  Requisitos: el DNS de ${BOLD}${ST}${NC} apunta a la IP pública de este\n"
          say "  servidor y los puertos 80 y 443 llegan desde internet.\n\n"
          say "  Correo para avisos de Let's Encrypt (Enter = sin correo): "
          read -r correo || correo=""
          correo="$(trim "$correo")"
          if [[ -n "$correo" && ! "$correo" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
            say "  ${RED}Correo no válido. No se ha cambiado nada.${NC}\n"
          else
            say "\n"
            https_activar letsencrypt "$BD" "$ST" "$UD" "$correo" \
              || say "\n  ${YELLOW}No se ha cambiado nada: el sitio sigue como estaba.${NC}\n"
          fi
        fi
        ;;
      2)
        forzar=0
        https_rutas "$BD" "$ST"
        if [[ -s "${HTTPS_DIR}/${ST}/fullchain.pem" ]]; then
          https_cert_info "${HTTPS_DIR}/${ST}/fullchain.pem"
          say "\n  Ya hay un autofirmado que vence el ${HTTPS_VENCE}.\n"
          say "  Uno nuevo cambia la huella: quien lo marcó como confiable tendrá que repetirlo.\n"
          ask_yn "¿Generar uno nuevo?" n && forzar=1
        fi
        say "\n"
        https_activar autofirmado "$BD" "$ST" "$UD" "" "$forzar" \
          || say "\n  ${YELLOW}No se ha cambiado nada: el sitio sigue como estaba.${NC}\n"
        ;;
      3)
        https_rutas "$BD" "$ST"
        if [[ -z "$HTTPS_CRT" ]]; then
          say "\n  El sitio ya va por HTTP.\n"
        else
          say "\n  ${YELLOW}Frappe envía HSTS: los navegadores que ya entraron por HTTPS con un${NC}\n"
          say "  ${YELLOW}certificado válido seguirán exigiéndolo hasta 2 años y no abrirán el${NC}\n"
          say "  ${YELLOW}sitio por HTTP. Los archivos del certificado se conservan.${NC}\n\n"
          if ask_yn "¿Quitar HTTPS y volver a HTTP?" n; then
            say "\n"
            https_activar http "$BD" "$ST" "$UD" \
              || say "\n  ${YELLOW}No se ha cambiado nada: el sitio sigue como estaba.${NC}\n"
          else
            say "  Cancelado.\n"
          fi
        fi
        ;;
      0) exit 0 ;;
      *) say "  ${RED}Opción no válida. Elige una de la lista.${NC}\n"; sleep 1; continue ;;
    esac
    say "\n  ${BOLD}Enter${NC} para continuar: "
    read -r _ || exit 0
  done
)

# =============================================================================
#  MENÚ PRINCIPAL
# =============================================================================
so_actual() {
  local id ver
  id="$( . /etc/os-release 2>/dev/null; printf '%s' "${ID:-desconocido}" )"
  ver="$( . /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-0}" )"
  printf '%s-%s' "$id" "$ver"
}

# Aplica a las constantes globales la versión de Frappe elegida.
aplicar_version() {
  local v="$1"
  FRAPPE_VER="$v"
  FRAPPE_BRANCH="${FV_RAMA[$v]}"
  PYTHON_VERSION="${FV_PYTHON[$v]}"
  NODE_VERSION="${FV_NODE[$v]}"
  MARIADB_VERSION="${FV_DB[$v]}"
  APPS_DISPONIBLES="${FV_APPS[$v]}"
  WIKI_BRANCH="${FV_WIKI[$v]}"
  STATE_DIR="${VARDIR}/lib/bashcore-frappe${v}"
  LOG_FILE="${VARDIR}/log/bashcore-frappe${v}.log"
  PROGRESS_FILE="${STATE_DIR}/progress"
  construir_pasos
}

# Compatibilidad: o la combinación está soportada o no lo está. La distinción
# entre "probado" y "tolerado" era ruido para quien instala: ninguna de las dos
# cambiaba lo que el script hacía a continuación.
so_compatible() {   # versión de Frappe · devuelve 0 si el SO actual sirve
  local v="$1" so; so="$(so_actual)"
  case " ${FV_SO_OK[$v]} ${FV_SO_AVISO[$v]:-} " in
    *" ${so} "*) return 0 ;;
  esac
  return 1
}

# Sólo se invoca como red de seguridad: el menú ya filtra por sistema. Explica
# POR QUÉ no es compatible antes de pedir confirmación, en vez de limitarse a
# rechazar la elección.
validar_so() {
  local v="$1" so otra alternativas="" _r
  so="$(so_actual)"
  so_compatible "$v" && return 0

  pantalla "Combinación no compatible"
  say "  ${RED}${BOLD}Frappe ${v} no es compatible con ${so}.${NC}\n\n"
  say "  Frappe ${v} declara ${BOLD}Python ${FV_PYTHON[$v]}${NC} y ${BOLD}Node ${FV_NODE[$v]}${NC} en su\n"
  say "  pyproject.toml y su package.json. En ${so} esas versiones no están\n"
  say "  disponibles en los repositorios, así que 'bench init' fallaría al\n"
  say "  construir el entorno virtual, o los assets no compilarían.\n\n"
  say "  Sistemas soportados por Frappe ${v}: ${BOLD}${FV_SO_OK[$v]} ${FV_SO_AVISO[$v]:-}${NC}\n\n"
  for otra in 16 15; do
    [[ "$otra" == "$v" ]] && continue
    so_compatible "$otra" && alternativas+="${otra} "
  done
  if [[ -n "$alternativas" ]]; then
    say "  En ${so} sí puedes instalar: ${GREEN}${BOLD}Frappe ${alternativas% }${NC}\n\n"
  fi
  say "  ${BOLD}Enter${NC} elige otra versión. ${BOLD}SEGUIR${NC} instala igualmente,\n"
  say "  bajo tu responsabilidad: "
  read -r _r || _r=""
  if [[ "$(trim "${_r^^}")" == "SEGUIR" ]]; then
    warn "Instalación FORZADA de Frappe ${v} sobre ${so} a petición del operador."
    return 0
  fi
  return 1
}

menu_version() {
  local so v i op; so="$(so_actual)"
  local -a compatibles=()
  for v in 16 15; do
    so_compatible "$v" && compatibles+=("$v")
  done

  # Ningún Frappe soportado en este sistema: decirlo claro y volver, en lugar
  # de ofrecer cuatro opciones que van a fallar todas.
  if (( ${#compatibles[@]} == 0 )); then
    pantalla "Sistema no soportado"
    say "  ${RED}${BOLD}Ninguna versión de Frappe es compatible con ${so}.${NC}\n\n"
    say "  Sistemas soportados:\n"
    for v in 16 15; do
      say "    Frappe ${v}  ·  ${FV_SO_OK[$v]} ${FV_SO_AVISO[$v]:-}\n"
    done
    say "\n  Usa uno de esos sistemas. ${BOLD}Enter${NC} para volver: "
    read -r _ || true
    return 1
  fi

  # 'T' existe para las pruebas de laboratorio: permite elegir una rama que la
  # matriz no da por compatible. No es un atajo silencioso — al elegirla,
  # validar_so explica el porqué y exige escribir SEGUIR.
  local -a listadas=()
  local todas=0
  while :; do
    if (( todas )); then listadas=(16 15); else listadas=("${compatibles[@]}"); fi
    pantalla "Versión de Frappe a instalar"
    i=1
    for v in "${listadas[@]}"; do
      say "    ${BOLD}${i}${NC}) Frappe ${v}  · Python ${FV_PYTHON[$v]} · Node ${FV_NODE[$v]} · $(apps_bonitas "${FV_APPS[$v]}")"
      so_compatible "$v" || say "  ${RED}(no compatible con ${so})${NC}"
      say "\n"
      i=$((i+1))
    done
    say "    ${BOLD}0${NC}) Volver\n\n"
    if (( todas )); then
      say "  Todas las ramas. Las marcadas en rojo piden confirmación.\n\n  > "
    else
      say "  Compatibles con ${BOLD}${so}${NC}. ${BOLD}T${NC} muestra todas.\n\n  > "
    fi
    read -r op || op=0
    op="$(trim "${op}")"
    case "${op^^}" in
      0) return 1 ;;
      T) todas=1; continue ;;
    esac
    if [[ "$op" =~ ^[0-9]+$ ]] && (( op >= 1 && op <= ${#listadas[@]} )); then
      aplicar_version "${listadas[$((op-1))]}"
      if validar_so "$FRAPPE_VER"; then return 0; fi
    else
      say "  ${RED}Opción no válida. Elige un número de la lista.${NC}\n"; sleep 1
    fi
  done
}

# =============================================================================
#  REPARACIÓN DEL ARRANQUE  [v2.2.0]
#  Un despliegue que sólo funciona hasta el primer reinicio no está desplegado.
#  Esta función arregla un servidor YA instalado sin preguntar nada, sin apt y
#  sin tocar MariaDB, el sitio ni el sudoers. Es idempotente.
#
#  Las dos causas, verificadas en campo:
#   1. nginx era el único servicio que el script nunca habilitaba: mariadb,
#      redis-server y supervisor llevaban 'enable --now', nginx sólo 'reload'.
#      En una VM no se nota (el postinst del .deb lo habilita), pero en una
#      plantilla LXC ese postinst corre con policy-rc.d denegando acciones de
#      systemd y el enable se pierde EN SILENCIO. Al reiniciar, nadie abre el
#      puerto 80: ERR_CONNECTION_REFUSED.
#   2. La unidad de supervisor de Ubuntu declara sólo
#          After=network.target nss-lookup.target
#      así que lanza los gunicorn y los workers ANTES de que MariaDB acepte
#      conexiones. Mueren, se agotan los 3 startretries en segundos y quedan
#      en FATAL para siempre: 502 hasta que alguien entra por SSH.
# =============================================================================
# --- Saneador de configuración de Nginx  [v2.3.0] ---------------------------
# Lee el error exacto de 'nginx -t', localiza la directiva duplicada y la
# comenta. REGLA DE ORO: sólo toca archivos que crea este script. Si el
# duplicado está en configuración ajena (nginx.conf del sistema, la que genera
# Frappe, algo escrito a mano), NO la modifica: lo dice y se detiene.
_ngx_comentar() {   # archivo · línea
  python3 - "$1" "$2" <<'PYNGX'
import sys
f, n = sys.argv[1], int(sys.argv[2])
lineas = open(f, encoding='utf-8').read().split('\n')
if n < 1 or n > len(lineas):
    sys.exit(1)
i = n - 1
# Una directiva puede ocupar VARIAS líneas (log_format es el caso típico):
# comentar sólo la primera dejaría las continuaciones sueltas y el archivo
# quedaría peor que antes. Se comenta hasta la línea que cierra con ';'.
while i < len(lineas):
    lineas[i] = '# [bashcore: duplicada] ' + lineas[i]
    if lineas[i].rstrip().endswith(';'):
        break
    i += 1
open(f, 'w', encoding='utf-8').write('\n'.join(lineas))
PYNGX
}

_nginx_sanar() {
  local intentos=0 salida directiva archivo linea patron
  # Un único sed extrae las tres piezas del mensaje de nginx:
  #   "server_tokens" directive is duplicate in /ruta/archivo.conf:6
  patron='s/.*"\([^"]*\)" directive is duplicate in \([^:]*\):\([0-9]*\).*/'
  while (( intentos < 6 )); do
    salida="$( { nginx -t 2>&1 || true; } )"
    printf '%s' "$salida" | grep -q 'test is successful' && return 0
    directiva="$(printf '%s\n' "$salida" | sed -n "${patron}\\1/p" | head -1)"
    archivo="$( printf '%s\n' "$salida" | sed -n "${patron}\\2/p" | head -1)"
    linea="$(   printf '%s\n' "$salida" | sed -n "${patron}\\3/p" | head -1)"
    [[ -n "$archivo" && -n "$linea" ]] || return 1
    case "$archivo" in
      */00-bashcore-hardening.conf|*/00-frappe-logformat.conf) ;;
      *) r_bad "'${directiva}' duplicada en ${archivo}:${linea}."
         r_bad "Ese archivo no lo gestiona este script: no lo toco. Revísalo a mano."
         return 1 ;;
    esac
    _ngx_comentar "$archivo" "$linea" || { r_bad "no pude editar ${archivo}:${linea}"; return 1; }
    r_act "'${directiva}' duplicada en $(basename "$archivo"):${linea} -> comentada."
    intentos=$((intentos+1))
  done
  return 1
}

reparar_arranque() {
  # Una herramienta de reparación NUNCA debe abortar a la primera dificultad:
  # justo se usa cuando el sistema está roto. 'set +e' no basta, el trap ERR
  # sigue disparando, así que se retira explícitamente.
  set +e
  trap - ERR

  local es_ct=0 svc en aciertos=0 total=0
  systemd-detect-virt -c >/dev/null 2>&1 && es_ct=1

  r_ok()   { say "    ${GREEN}[ OK ]${NC} $*\n"; }
  r_bad()  { say "    ${RED}[FALLA]${NC} $*\n"; }
  r_act()  { say "    ${BOLD}[ARREGLO]${NC} $*\n"; }
  r_inf()  { say "    ${BLUE}[INFO]${NC} $*\n"; }
  r_wrn()  { say "    ${YELLOW}[AVISO]${NC} $*\n"; }
  r_chk()  { local d="$1"; shift; total=$((total+1))
             if "$@" >/dev/null 2>&1; then r_ok "$d"; aciertos=$((aciertos+1))
             else r_bad "$d"; fi; }

  say "\n${BOLD}  REPARACIÓN DEL ARRANQUE${NC}\n\n"

  if ! detectar_instalacion; then
    r_bad "No encontré ninguna instalación de Frappe en ${HOMEBASE}."
    r_inf "Nada que reparar. Si el bench está en otra ruta, muévelo o avisa."
    say "\n"
    return 1
  fi
  local BD="$BENCH_DETECTADO" UD="$USER_DETECTADO" ST="$SITIO_DETECTADO"
  r_ok "bench: ${BD}  ·  usuario: ${UD}  ·  sitio: ${ST:-(ninguno)}"
  (( es_ct )) && r_inf "Entorno: contenedor LXC."

  # --- 1. Habilitar cada servicio en el arranque -----------------------------
  say "\n  ${BOLD}1. Servicios habilitados en el arranque${NC}\n"
  for svc in mariadb redis-server nginx supervisor cron; do
    systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "^${svc}.service" || continue
    # OJO: 'is-enabled' devuelve código != 0 cuando responde 'disabled', que
    # es información válida. Se recoge la salida, no el código de salida.
    en="$(systemctl is-enabled "$svc" 2>/dev/null)"; en="${en%%$'\n'*}"
    if [[ "$en" == "enabled" || "$en" == "static" ]]; then
      r_inf "${svc}: ya estaba habilitado."
    elif systemctl enable "$svc" >/dev/null 2>&1; then
      r_act "${svc}: HABILITADO (antes: ${en:-desconocido})."
    else
      r_bad "${svc}: no se pudo habilitar."
    fi
  done

  # --- 2. Orden de arranque mediante drop-ins --------------------------------
  # Drop-ins y no ediciones de las unidades: sobreviven a las actualizaciones
  # de los paquetes y se pueden borrar sin dejar rastro.
  say "\n  ${BOLD}2. Orden de arranque (Supervisor detrás de MariaDB y Redis)${NC}\n"
  _dropin() {
    local u="$1" f="$2"; shift 2
    mkdir -p "${ETC}/systemd/system/${u}.service.d" 2>/dev/null
    printf '%s\n' "$@" > "${ETC}/systemd/system/${u}.service.d/${f}" 2>/dev/null \
      && r_act "${u}: ${f}" || r_bad "${u}: no pude escribir ${f}"
  }
  _dropin supervisor 10-frappe-orden.conf \
    '# bashcore v2.2.0: supervisor NUNCA antes de MariaDB y Redis.' \
    '[Unit]' \
    'After=network-online.target mariadb.service redis-server.service' \
    'Wants=network-online.target mariadb.service' \
    '' '[Service]' 'Restart=on-failure' 'RestartSec=10' 'TimeoutStartSec=180'
  _dropin nginx 10-frappe-orden.conf \
    '# bashcore v2.2.0: nginx tras supervisor y con reintento.' \
    '[Unit]' \
    'After=network-online.target supervisor.service' \
    'Wants=network-online.target' \
    '' '[Service]' 'Restart=on-failure' 'RestartSec=5'
  _dropin mariadb 10-frappe-arranque.conf \
    '[Service]' '# "infinity" rompe dentro de LXC: alto pero finito.' \
    'LimitNOFILE=1048576' 'Restart=on-failure' 'RestartSec=10'
  if systemctl list-unit-files redis-server.service 2>/dev/null | grep -q '^redis-server.service'; then
    _dropin redis-server 10-frappe-arranque.conf \
      '[Service]' 'Restart=always' 'RestartSec=5'
  fi

  # --- 3. Configuración de Nginx --------------------------------------------
  say "\n  ${BOLD}3. Configuración de Nginx${NC}\n"
  if [[ -f "${BD}/config/nginx.conf" ]]; then
    ln -sf "${BD}/config/nginx.conf" "${ETC}/nginx/conf.d/frappe-bench.conf" 2>/dev/null \
      && r_act "conf.d/frappe-bench.conf enlazado." || r_bad "no pude enlazar frappe-bench.conf"
  else
    r_wrn "Falta ${BD}/config/nginx.conf: lo regenero como ${UD}."
    su - "$UD" -c "cd '${BD}' && bench setup nginx --yes" >/dev/null 2>&1
    [[ -f "${BD}/config/nginx.conf" ]] \
      && ln -sf "${BD}/config/nginx.conf" "${ETC}/nginx/conf.d/frappe-bench.conf" \
      && r_act "nginx.conf regenerado y enlazado." \
      || r_bad "no se pudo regenerar nginx.conf."
  fi
  # El 'default' de Ubuntu reaparece con cada actualización del paquete y roba
  # el puerto 80.
  if [[ -e "${ETC}/nginx/sites-enabled/default" ]]; then
    rm -f "${ETC}/nginx/sites-enabled/default" && r_act "sitio 'default' de Ubuntu deshabilitado."
  else
    r_inf "sitio 'default' de Ubuntu: ya estaba fuera."
  fi
  # La config que genera Frappe usa 'access_log ... main;' y el paquete de
  # nginx de Ubuntu NO define ese formato: 'nginx -t' falla con
  # unknown log format "main" y el servicio no arranca ni a mano ni en el boot.
  if grep -rqs '^[[:space:]]*log_format[[:space:]]\+main' \
       "${ETC}/nginx/nginx.conf" "${ETC}/nginx/conf.d/" 2>/dev/null; then
    r_inf "log_format 'main': ya definido."
  else
    mkdir -p "${ETC}/nginx/conf.d" 2>/dev/null
    cat > "${ETC}/nginx/conf.d/00-frappe-logformat.conf" <<'NGXLOGF'
# bashcore v2.2.0: la configuración de Frappe usa 'access_log ... main;' y el
# paquete de nginx de Ubuntu no define ese formato (el de nginx.org sí).
log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                '$status $body_bytes_sent "$http_referer" '
                '"$http_user_agent" "$http_x_forwarded_for"';
NGXLOGF
    r_act "log_format 'main' definido."
  fi


  # --- 3.c Certificado HTTPS [H1] -------------------------------------------
  # Un site_config.json que apunta a un certificado borrado o vencido impide
  # arrancar nginx ('cannot load certificate') y tumba TODO, también el 80.
  # El saneador de duplicados de abajo no lo arreglaría: se trata aquí, antes.
  if [[ -n "$ST" ]]; then
    https_rutas "$BD" "$ST"
    if [[ -n "$HTTPS_CRT" ]]; then
      https_cert_info "$HTTPS_CRT"
      if (( HTTPS_EXISTE )) && [[ -r "$HTTPS_KEY" ]] \
         && openssl x509 -checkend 0 -noout -in "$HTTPS_CRT" >/dev/null 2>&1; then
        r_ok "certificado ${HTTPS_TIPO} vigente hasta el ${HTTPS_VENCE}."
      else
        case "$HTTPS_TIPO" in
          autofirmado)
            if _https_autofirmado "$ST" 1; then
              r_act "certificado autofirmado regenerado (la huella cambia)."
            else
              r_bad "no pude regenerar el autofirmado. Vuelve a HTTP con: bash $0 --https"
            fi ;;
          letsencrypt)
            if certbot renew --cert-name "$ST" --non-interactive >/dev/null 2>&1 \
               && [[ -r "$HTTPS_CRT" ]]; then
              r_act "certificado de Let's Encrypt renovado."
            else
              r_bad "Let's Encrypt no renovó ${ST}: revisa el DNS y el puerto 80,"
              r_bad "o vuelve a HTTP / al autofirmado con: bash $0 --https"
            fi ;;
          *)
            r_bad "falta o venció ${HTTPS_CRT}, que este script no gestiona."
            r_bad "Reponlo, o cambia de certificado con: bash $0 --https" ;;
        esac
      fi
      # Sin dns_multitenant bench ignora el certificado y no abre el 443.
      local dnsm
      dnsm="$(_https_json_get "${BD}/sites/common_site_config.json" dns_multitenant)"
      if [[ "$dnsm" != "True" && "$dnsm" != "1" ]]; then
        if su - "$UD" -c "cd $(sh_quote "$BD") && bench config dns_multitenant on && bench setup nginx --yes" >/dev/null 2>&1; then
          mkdir -p "${HTTPS_DIR}/${ST}" && : > "${HTTPS_DIR}/${ST}/.dns_multitenant-por-bashcore"
          r_act "dns_multitenant activado y Nginx regenerado: sin él no se abría el 443."
        else
          r_bad "el bench no está en dns_multitenant y no pude activarlo: Nginx no abre el 443."
        fi
      fi
      if [[ "$HTTPS_TIPO" == letsencrypt ]] && ! systemctl is-enabled --quiet certbot.timer 2>/dev/null; then
        systemctl enable --now certbot.timer >/dev/null 2>&1 \
          && r_act "certbot.timer habilitado: renovación automática." \
          || r_bad "no pude habilitar certbot.timer."
      fi
    fi
  fi

  # --- 3.b Directivas duplicadas que impiden arrancar nginx ----------------
  # Síntoma real en campo:
  #   [emerg] "server_tokens" directive is duplicate in
  #           /etc/nginx/conf.d/00-bashcore-hardening.conf:6
  # nginx queda 'enabled' pero no arranca: el puerto 80 sigue cerrado y el
  # navegador dice ERR_CONNECTION_REFUSED igual que si no estuviera habilitado.
  # Causa: el hardening llegó por dos caminos a la vez (incrustado en
  # nginx.conf por una versión vieja + el snippet de conf.d de una nueva).
  if [[ -f "${ETC}/nginx/nginx.conf" ]] \
     && [[ -f "${ETC}/nginx/conf.d/00-bashcore-hardening.conf" ]] \
     && grep -q 'BASHCORE-HARDENING' "${ETC}/nginx/nginx.conf" 2>/dev/null; then
    cp -n "${ETC}/nginx/nginx.conf" "${ETC}/nginx/nginx.conf.antes-de-reparar" 2>/dev/null
    sed -i '\|--- BASHCORE-HARDENING|,\|--- /BASHCORE-HARDENING ---|d' "${ETC}/nginx/nginx.conf"
    r_act "retirado el hardening incrustado en nginx.conf (duplicaba el de conf.d)."
  fi

  if nginx -t >/dev/null 2>&1; then
    r_inf "nginx -t: la configuración ya era válida."
  elif _nginx_sanar; then
    r_ok "nginx -t: configuración saneada y VÁLIDA."
  else
    r_bad "nginx -t falla por algo que no puedo resolver solo:"
    { nginx -t 2>&1 || true; } | sed 's/^/        /' > /tmp/.bc_ngx0
    while IFS= read -r _l; do say "${_l}\n"; done < /tmp/.bc_ngx0
    rm -f /tmp/.bc_ngx0
  fi

  # --- 3.c node para Socket.io ----------------------------------------------
  # Supervisor lanza 'bench socketio' sin shell de login: sin un node en el
  # PATH global el proceso queda en BACKOFF. El sitio responde 200 igual, así
  # que el fallo pasa inadvertido: de ahí que se compruebe explícitamente.
  say "\n  ${BOLD}3b. node para Socket.io${NC}\n"
  if [[ -x /usr/bin/node ]]; then
    r_inf "node: /usr/bin/node -> $(readlink -f /usr/bin/node 2>/dev/null)"
  else
    r_bad "/usr/bin/node NO existe: Socket.io no puede arrancar."
  fi
  NEW_USER="${UD}" USER_HOME="$(dirname "$BD")" enlazar_node "$UD" "$(dirname "$BD")" > /tmp/.bc_node 2>/dev/null
  if [[ -s /tmp/.bc_node ]]; then
    r_act "node enlazado: $(cat /tmp/.bc_node)"
  else
    r_bad "no encontré node. Pruébalo con: su - ${UD} -c 'command -v node'"
  fi
  rm -f /tmp/.bc_node

  # --- 4. Configuración de Supervisor ---------------------------------------
  say "\n  ${BOLD}4. Configuración de Supervisor${NC}\n"
  if [[ -f "${BD}/config/supervisor.conf" ]]; then
    mkdir -p "${ETC}/supervisor/conf.d" 2>/dev/null
    ln -sf "${BD}/config/supervisor.conf" "${ETC}/supervisor/conf.d/frappe-bench.conf" 2>/dev/null \
      && r_act "conf.d/frappe-bench.conf enlazado." || r_bad "no pude enlazar."
  else
    r_wrn "Falta ${BD}/config/supervisor.conf: lo regenero como ${UD}."
    su - "$UD" -c "cd '${BD}' && bench setup supervisor --yes" >/dev/null 2>&1
    [[ -f "${BD}/config/supervisor.conf" ]] \
      && ln -sf "${BD}/config/supervisor.conf" "${ETC}/supervisor/conf.d/frappe-bench.conf" \
      && r_act "supervisor.conf regenerado y enlazado." \
      || r_bad "no se pudo regenerar supervisor.conf."
  fi
  # La plantilla de Frappe deja startretries=3 y startsecs por defecto: en un
  # arranque en frío eso se agota antes de que termine la recuperación de
  # InnoDB. OJO: 'bench setup supervisor' regenera el archivo y borra esto.
  if [[ ! -f "${BD}/config/supervisor.conf" ]] || ! command -v python3 >/dev/null 2>&1; then
    :
  elif grep -q 'bashcore-arranque' "${BD}/config/supervisor.conf" 2>/dev/null; then
    r_inf "startretries: ya estaba ajustado."
  else
    # La salida de python va a /dev/null: el resultado se comprueba después
    # sobre el archivo, que es la única evidencia que importa.
    python3 - "${BD}/config/supervisor.conf" >/dev/null 2>&1 <<'PYSUPREP'
import re, sys, shutil
p = sys.argv[1]
src = open(p, encoding='utf-8').read()
if 'bashcore-arranque' in src:
    sys.exit(0)
shutil.copy2(p, p + '.antes-de-reparar')
out = []
for b in re.split(r'(?m)^(?=\[)', src):
    if b.startswith('[program:'):
        c = b.rstrip('\n')
        for k in ('startretries=10', 'startsecs=10'):
            nombre = k.split('=')[0]
            if re.search(r'(?m)^%s\s*=' % nombre, c):
                c = re.sub(r'(?m)^%s\s*=.*$' % nombre, k, c)
            else:
                c += '\n' + k
        b = c + '\n\n'
    out.append(b)
open(p, 'w', encoding='utf-8').write(
    '; bashcore-arranque: startretries=10 / startsecs=10.\n'
    '; 3 reintentos se agotaban antes de que MariaDB estuviera lista.\n'
    '; "bench setup supervisor" REGENERA este archivo y borra el ajuste.\n'
    + ''.join(out))
PYSUPREP
    chown "${UD}:${UD}" "${BD}/config/supervisor.conf" 2>/dev/null
    if grep -q 'bashcore-arranque' "${BD}/config/supervisor.conf" 2>/dev/null; then
      r_act "startretries=10 / startsecs=10 en los programas de Frappe."
      r_inf "copia previa: config/supervisor.conf.antes-de-reparar"
    else
      r_bad "no pude ajustar los reintentos de supervisor.conf."
    fi
  fi

  # --- 5. Unidad que espera a la base de datos ------------------------------
  # 'After=mariadb.service' sólo garantiza que systemd LANZÓ MariaDB, no que
  # la base de datos acepte conexiones. Tras un apagado sucio la recuperación
  # de InnoDB tarda decenas de segundos. Esta unidad espera de verdad.
  say "\n  ${BOLD}5. Red de seguridad de arranque (frappe-boot.service)${NC}\n"
  mkdir -p "$USRLOCALBIN" "${ETC}/systemd/system" 2>/dev/null
  cat > "${USRLOCALBIN}/frappe-boot-wait.sh" <<'BOOTWAIT'
#!/usr/bin/env bash
# Generado por bashcore-frappe v2.2.0 (reparar_arranque).
set -u
LOG=/var/log/frappe-boot.log
say() { printf '%s  %s\n' "$(date -Is)" "$*" >> "$LOG"; }
say "=== frappe-boot: inicio ==="

listo=0
for i in $(seq 1 60); do
  out="$(mariadb -u __sonda__ -p__sonda__ -h 127.0.0.1 -e 'SELECT 1' 2>&1)"
  case "$out" in *"Access denied"*|*"using password"*) listo=1; break ;; esac
  if [ -S /run/mysqld/mysqld.sock ] || [ -S /var/run/mysqld/mysqld.sock ]; then
    mariadb-admin --protocol=socket ping >/dev/null 2>&1 && { listo=1; break; }
  fi
  sleep 5
done
[ "$listo" = "1" ] && say "MariaDB lista." || say "AVISO: MariaDB no respondió en 5 min."

systemctl is-active --quiet supervisor || { say "arranco supervisor"; systemctl start supervisor >/dev/null 2>&1; }
# 'systemctl start' vuelve cuando el proceso EXISTE, no cuando su socket
# acepta peticiones. Con 'sleep 5' a ciegas, el primer supervisorctl fallaba
# con:  FileNotFoundError ... supervisor/xmlrpc.py line: 557
for i in $(seq 1 30); do
  supervisorctl pid >/dev/null 2>&1 && break
  sleep 2
done

# Red de seguridad: si nvm cambió de versión, el enlace global queda colgando
# y Socket.io no arranca. Se deja constancia en el log del arranque.
if [ ! -x /usr/bin/node ]; then
  say "AVISO: /usr/bin/node no es ejecutable; Socket.io fallará. Ejecuta: bash <script> --reparar"
fi

supervisorctl reread      >>"$LOG" 2>&1
supervisorctl update      >>"$LOG" 2>&1
supervisorctl restart all >>"$LOG" 2>&1
sleep 10
say "--- estado de supervisor ---"
supervisorctl status >>"$LOG" 2>&1

if nginx -t >/dev/null 2>&1; then
  systemctl is-active --quiet nginx || { say "arranco nginx"; systemctl start nginx >>"$LOG" 2>&1; }
else
  say "ERROR: nginx -t falla; no arranco nginx:"; nginx -t >>"$LOG" 2>&1
fi

SITIO="$(cat /etc/frappe-boot-site 2>/dev/null || true)"
if [ -n "$SITIO" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${SITIO}" http://127.0.0.1/ 2>/dev/null)"
  say "HTTP local para ${SITIO}: ${code:-000}"
fi
say "=== frappe-boot: fin ==="
exit 0
BOOTWAIT
  chmod 750 "${USRLOCALBIN}/frappe-boot-wait.sh" 2>/dev/null
  [[ -n "$ST" ]] && printf '%s\n' "$ST" > "${ETC}/frappe-boot-site" 2>/dev/null
  cat > "${ETC}/systemd/system/frappe-boot.service" <<BOOTUNIT
# Generado por bashcore-frappe v2.2.0 (reparar_arranque).
[Unit]
Description=Frappe: espera a MariaDB y levanta el grupo de Supervisor
After=network-online.target mariadb.service redis-server.service supervisor.service
Wants=network-online.target mariadb.service supervisor.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${USRLOCALBIN}/frappe-boot-wait.sh
TimeoutStartSec=420

[Install]
WantedBy=multi-user.target
BOOTUNIT
  systemctl daemon-reload >/dev/null 2>&1
  systemctl enable frappe-boot.service >/dev/null 2>&1 \
    && r_act "frappe-boot.service instalada y habilitada." \
    || r_bad "frappe-boot.service no se pudo habilitar."

  # --- 6. El sitio en /etc/hosts -------------------------------------------
  if [[ -n "$ST" ]]; then
    if grep -qE "[[:space:]]${ST}([[:space:]]|$)" "${ETC}/hosts" 2>/dev/null; then
      r_inf "/etc/hosts: el sitio ya estaba registrado."
    else
      printf '127.0.0.1 %s\n' "$ST" >> "${ETC}/hosts" 2>/dev/null \
        && r_act "/etc/hosts: añadido '127.0.0.1 ${ST}'."
    fi
  fi

  # --- 7. Levantarlo ahora, en el orden correcto ---------------------------
  say "\n  ${BOLD}6. Arrancando en el orden correcto${NC}\n"
  for svc in mariadb redis-server; do
    systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "^${svc}.service" || continue
    systemctl restart "$svc" >/dev/null 2>&1 && r_ok "${svc} reiniciado." || r_bad "${svc} no arrancó."
  done
  sleep 5
  systemctl restart supervisor >/dev/null 2>&1 && r_ok "supervisor reiniciado." || r_bad "supervisor no arrancó."
  sleep 5
  "${USRLOCALBIN}/frappe-boot-wait.sh" >/dev/null 2>&1
  if nginx -t >/dev/null 2>&1; then
    systemctl restart nginx >/dev/null 2>&1 && r_ok "nginx reiniciado." || r_bad "nginx no arrancó."
  else
    r_bad "nginx -t sigue fallando; NO lo reinicio. Error exacto:"
    { nginx -t 2>&1 || true; } | sed 's/^/        /' > /tmp/.bc_ngx
    while IFS= read -r l; do say "${l}\n"; done < /tmp/.bc_ngx
    rm -f /tmp/.bc_ngx
  fi

  # --- 8. Verificación -----------------------------------------------------
  say "\n  ${BOLD}7. Verificación${NC}\n"
  for svc in mariadb redis-server nginx supervisor; do
    systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "^${svc}.service" || continue
    r_chk "${svc}: arranca solo tras reiniciar" systemctl is-enabled "$svc"
    r_chk "${svc}: corriendo ahora"             systemctl is-active --quiet "$svc"
  done
  r_chk "frappe-boot.service habilitada" systemctl is-enabled frappe-boot.service
  r_chk "node en el PATH global"         test -x /usr/bin/node
  r_chk "Socket.io corriendo"            bash -c "supervisorctl status 2>/dev/null | grep -q 'node-socketio.*RUNNING'"
  r_chk "puerto 80 escuchando"           bash -c "ss -H -tln | grep -q ':80[[:space:]]'"
  r_chk "configuración de Nginx válida"  nginx -t

  if [[ -n "$ST" ]]; then
    local cod esquema="HTTP"
    # [H1] Con HTTPS el 80 responde 301: lo que hay que comprobar es el 443.
    https_rutas "$BD" "$ST"
    if [[ -n "$HTTPS_CRT" ]]; then
      esquema="HTTPS"
      r_chk "puerto 443 escuchando"       bash -c "ss -H -tln | grep -q ':443[[:space:]]'"
      r_chk "certificado HTTPS vigente"   openssl x509 -checkend 0 -noout -in "$HTTPS_CRT"
      cod="$(https_codigo_https "$ST")"
    else
      cod="$(https_codigo_http "$ST")"
    fi
    total=$((total+1))
    if [[ "$cod" =~ ^(200|302|303)$ ]]; then
      r_ok "el sitio responde por ${esquema} (${cod})."; aciertos=$((aciertos+1))
    else
      r_bad "el sitio devolvió ${cod} por ${esquema}."
    fi
  fi

  say "\n  ${BOLD}Resultado: ${aciertos}/${total} comprobaciones OK${NC}\n\n"
  if (( aciertos == total )); then
    say "  ${GREEN}${BOLD}Todo en orden.${NC} Confírmalo con la única prueba que vale:\n\n"
    say "      reboot\n"
    say "      # al volver:\n"
    say "      bash $0 --reparar    (vuelve a verificar; es idempotente)\n"
    say "      cat /var/log/frappe-boot.log\n\n"
  else
    say "  Revisa lo marcado en rojo. Registro del arranque: /var/log/frappe-boot.log\n"
    say "  Paquete completo para compartir: bash $0 --diag\n\n"
  fi
  if (( es_ct )); then
    say "  ${YELLOW}${BOLD}EN EL NODO PROXMOX, NO AQUÍ${NC}\n"
    say "    pct set <VMID> --onboot 1     # si el CT no arranca, nada de esto sirve\n"
    say "    pct set <VMID> --swap 4096    # 0MB de swap con assets de v16 es justo\n\n"
  fi
  return 0
}

# --- Despachador de --reparar ------------------------------------------------
# Va aquí, después de las funciones que usa y ANTES de que el script redirija
# la salida al log y entre en la Fase 0: reparar no es instalar.
if [[ "$ACTION" == "reparar" ]]; then
  if [[ -z "$BC_PREFIX" && "${EUID}" -ne 0 ]]; then
    echo "La reparación necesita root. Usa:  sudo -i  y luego  bash $0 --reparar" >&2
    exit 1
  fi
  if [[ -z "$BC_PREFIX" && ! -d /run/systemd/system ]]; then
    echo "Este sistema no arrancó con systemd como PID 1: no hay nada que habilitar." >&2
    exit 1
  fi
  reparar_arranque
  exit $?
fi

# --- Despachador de --atajos [T3] ---------------------------------------------
# Como --reparar, va antes de la Fase 0: no instala nada del sistema. Lo puede
# ejecutar root o el propio dueño del bench. Dentro de un 'if' para que un
# fallo no dispare el trap ERR con su "relanza el MISMO comando".
if [[ "$ACTION" == "atajos" ]]; then
  if ejecutar_atajos; then exit 0; else exit 1; fi
fi

# --- Despachador de --https [H1] ----------------------------------------------
# Como --reparar: actúa sobre un despliegue ya instalado, antes de la Fase 0.
if [[ "$ACTION" == "https" ]]; then
  if [[ -z "$BC_PREFIX" && "${EUID}" -ne 0 ]]; then
    echo "HTTPS necesita root. Usa:  sudo -i  y luego  bash $0 --https" >&2
    exit 1
  fi
  if https_menu; then exit 0; else exit 1; fi
fi

menu_principal() {
  while :; do
    pantalla "¿Qué quieres hacer?"
    say "    ${BOLD}1${NC}) Instalar      · despliegue limpio con hardening CIS\n"
    say "    ${BOLD}2${NC}) Diagnosticar  · revisar servicios, sitio y errores\n"
    say "    ${BOLD}3${NC}) Reparar       · que el sitio vuelva tras reiniciar (no reinstala)\n"
    say "    ${BOLD}4${NC}) Desinstalar   · borrar todo y dejar el sistema como estaba\n"
    say "    ${BOLD}5${NC}) Atajos        · 'migrate' en vez de 'bench --site <sitio> migrate'\n"
    say "    ${BOLD}6${NC}) HTTPS         · activar, cambiar o quitar el certificado del sitio\n"
    say "    ${BOLD}7${NC}) Salir\n\n  > "
    local op; read -r op || op=7
    case "$(trim "${op}")" in
      1) if menu_version; then return 0; fi ;;   # continúa a la instalación
      2) menu_diagnostico ;;          # vuelve al menú al terminar
      3) reparar_arranque ;;          # vuelve al menú al terminar
      4) desinstalar ;;               # vuelve al menú al terminar
      5) ejecutar_atajos || true ;;   # [T3] vuelve al menú al terminar
      6) https_menu || true ;;        # [H1] vuelve al menú al terminar
      7) say "\n  Hasta luego.\n\n"; exit 0 ;;
      *) say "  ${RED}Opción no válida. Elige una de la lista.${NC}\n" ;;
    esac
  done
}

# =============================================================================
#  FASE 0: VERIFICACIONES PREVIAS
# =============================================================================
if [[ -z "$BC_PREFIX" && "${EUID}" -ne 0 ]]; then
  echo -e "${RED}[FAIL]${NC} Este script debe ejecutarse como root. Usa: sudo -i"
  exit 1
fi

# [C2] El log se abre AHORA, antes de cualquier otra cosa, y con permisos 0600
# porque acumula el detalle completo de la instalación.
mkdir -p "$(dirname "$LOG_FILE")" "$STATE_DIR" "$ROOTDIR"

# [F7] El estado guardado puede venir de una versión anterior del script. Los
# pasos de MariaDB de la v2/v3 escribieron 'skip-name-resolve' y dejaron la
# autenticación TCP rota: hay que reaplicarlos, no saltarlos.
STATE_VERSION=5
PREV_STATE_VERSION="$(cat "${STATE_DIR}/version" 2>/dev/null || echo 0)"
if [[ "$PREV_STATE_VERSION" != "$STATE_VERSION" ]]; then
  if [[ -f "${STATE_DIR}/fase2_config.done" || -f "${STATE_DIR}/fase1_sshd.done" ]]; then
    rm -f "${STATE_DIR}/fase2_config.done" "${STATE_DIR}/fase2_secure.done" \
          "${STATE_DIR}/fase1_sshd.done"
    echo "  Estado previo v${PREV_STATE_VERSION}: se reaplicarán los pasos de SSH y"
    echo "  MariaDB (keepalive que cortaba sesiones + autenticación TCP)."
  fi
  echo "$STATE_VERSION" > "${STATE_DIR}/version"
fi
touch "$LOG_FILE"; chmod 600 "$LOG_FILE"
# El detalle va ÚNICAMENTE al log: la pantalla queda para la tarjeta. El log
# sigue conteniendo todo, que es la fuente de verdad ante cualquier fallo.
exec >> "$LOG_FILE" 2>&1

banner_izone
say "        Frappe 16 · 15   ·   ERPNext · HRMS · Lending · Wiki\n"
say "        $(so_actual) · CIS Hardening · ${VERSION_SCRIPT}\n\n"
echo -e "\n### iZone bashcore-frappe ${VERSION_SCRIPT} | Inicio: $(date -Is) | PID $$ ###"
[[ -n "$BC_PREFIX" ]] && warn "MODO PRUEBAS: todas las rutas bajo ${BC_PREFIX}"

phase "FASE 0: VERIFICACIONES PREVIAS"
ok "Ejecutando como root (EUID ${EUID})."

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${VERSION_ID:-}" == "24.04" ]]; then
    ok "SO: ${PRETTY_NAME}"
  else
    warn "SO: ${PRETTY_NAME:-desconocido}. Validado solo en Ubuntu 24.04 LTS."
  fi
fi

ARCH="$(dpkg --print-architecture)"
[[ "$ARCH" == "amd64" || "$ARCH" == "arm64" ]] || { fail "Arquitectura sin binarios de wkhtmltopdf: $ARCH"; exit 1; }
ok "Arquitectura: ${ARCH}"

# --- [P1] Detección de virtualización: Proxmox CT (LXC) vs VM/físico ------
IS_CT=0; CT_KIND="none"; CT_UNPRIV=0
if command -v systemd-detect-virt >/dev/null 2>&1; then
  # Cuando NO hay contenedor imprime 'none' y sale con código 1: el '|| true'
  # evita que set -e aborte y que se concatene un segundo 'none'.
  CT_KIND="$(systemd-detect-virt -c 2>/dev/null || true)"
  CT_KIND="$(trim "${CT_KIND:-none}")"
fi
if [[ "$CT_KIND" == "none" || -z "$CT_KIND" ]]; then
  # Fallback sin systemd-detect-virt: la variable que inyecta LXC en PID 1.
  if grep -qa 'container=lxc' /proc/1/environ 2>/dev/null; then CT_KIND="lxc"; fi
fi
case "$CT_KIND" in
  lxc|lxc-libvirt|systemd-nspawn|docker|podman) IS_CT=1 ;;
esac

if (( IS_CT )); then
  # uid_map: si el UID 0 del contenedor no es el 0 del host, es NO privilegiado.
  if [[ -r /proc/self/uid_map ]] && ! grep -qE '^[[:space:]]*0[[:space:]]+0[[:space:]]' /proc/self/uid_map; then
    CT_UNPRIV=1
  fi
  if (( CT_UNPRIV )); then
    info "Entorno: contenedor (${CT_KIND})."
  else
    info "Entorno: contenedor (${CT_KIND})."
  fi
  info "Se aplican los ajustes propios de un entorno contenedorizado."
else
  ok "Entorno: VM o hardware físico."
fi

# --- [P9] El script depende de systemctl en todas las fases ----------------
if [[ -z "$BC_PREFIX" && ! -d /run/systemd/system ]]; then
  fail "Este servidor no arrancó con systemd como PID 1."
  fail "Usa una imagen de Ubuntu 24.04 estándar, con systemd como PID 1."
  fail "Si es un CT, revisa: pct config <VMID> y que no esté en modo 'unmanaged'."
  exit 1
fi

# --- [ARM] Comprobaciones propias de arm64 (Raspberry Pi y similares) -------
# Sólo en arm64; en amd64 este bloque no hace nada. Avisa, no bloquea.
ARM_PLACA=""
if [[ "$ARCH" == "arm64" ]]; then
  if [[ -r /proc/device-tree/model ]]; then
    ARM_PLACA="$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || true)"
    [[ -n "$ARM_PLACA" ]] && info "Placa: ${ARM_PLACA}"
  fi
  # Redis (jemalloc) y otros binarios de los repositorios asumen páginas de
  # 4 KB. Un kernel de 16 KB, como el de Raspberry Pi OS en la Pi 5, los tumba.
  ARM_PAGINA="$(getconf PAGESIZE 2>/dev/null || echo 0)"
  if [[ "$ARM_PAGINA" == "4096" ]]; then
    ok "Páginas del kernel: 4096 bytes."
  else
    warn "Kernel con páginas de ${ARM_PAGINA} bytes: Redis o MariaDB pueden no arrancar."
    warn "Usa Ubuntu Server para Raspberry Pi, que trae páginas de 4 KB."
  fi
  # Raíz en microSD: más lenta y con desgaste por escritura.
  case "$(findmnt -n -o SOURCE / 2>/dev/null || true)" in
    /dev/mmcblk*)
      warn "El sistema está en una microSD: la instalación será más lenta."
      info "Para producción conviene un SSD (NVMe o USB)."
      # Si hiciera falta swap (menos de ~4 GB de RAM), 2 GB en vez de 4:
      # menos escrituras sobre la tarjeta. Con 8 GB no se crea swap.
      SWAP_SIZE="2G" ;;
  esac
  # La Pi no trae reloj con batería: hasta que NTP sincroniza, la fecha puede
  # ir atrasada y apt rechaza los repositorios con "is not valid yet".
  if [[ -z "$BC_PREFIX" ]] && command -v timedatectl >/dev/null 2>&1; then
    for _i in $(seq 45); do
      [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" == "yes" ]] && break
      (( _i == 1 )) && info "Esperando a que el reloj se sincronice por NTP (hasta 90 s)..."
      sleep 2
    done
    if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" == "yes" ]]; then
      ok "Reloj sincronizado: $(date '+%Y-%m-%d %H:%M')"
    else
      warn "El reloj no está sincronizado ($(date '+%Y-%m-%d %H:%M'))."
      warn "Si apt falla con 'not valid yet', corrige la hora y relanza."
    fi
  fi
fi

MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
SWAP_MB=$(awk '/SwapTotal/{print int($2/1024)}' /proc/meminfo)
ok "RAM: ${MEM_MB}MB | Swap: ${SWAP_MB}MB"

# La compilación de assets de la v16 (esbuild + yarn) es el pico de memoria.
if (( MEM_MB < MIN_RAM_MB && SWAP_MB < 2048 )); then
  if (( IS_CT )); then
    # [P3] Dentro de un CT el swapfile no funciona: el swap lo administra el
    # host vía cgroup. Crearlo aquí falla o, peor, queda inservible.
    warn "RAM insuficiente (${MEM_MB}MB) y sin swap, y estamos en un CT."
    warn "En un contenedor el swap se define en el sistema anfitrión."
    warn "Sin eso, 'bench build' (esbuild/yarn) puede morir por OOM."
    info "Continúo y acoto NODE_OPTIONS para reducir el riesgo."
  elif is_done swap; then
    skip "Swap"
  else
    warn "Menos de 4GB de RAM sin swap: la compilación de assets puede fallar."
    info "Creando swapfile de ${SWAP_SIZE}..."
    if fallocate -l "$SWAP_SIZE" "${BC_PREFIX}/swapfile" 2>/dev/null \
       || dd if=/dev/zero of="${BC_PREFIX}/swapfile" bs=1M count=4096 status=none; then
      chmod 600 "${BC_PREFIX}/swapfile"
      mkswap "${BC_PREFIX}/swapfile" >/dev/null
      swapon "${BC_PREFIX}/swapfile"
      grep -q '^/swapfile' "${ETC}/fstab" 2>/dev/null \
        || echo '/swapfile none swap sw 0 0' >> "${ETC}/fstab"
      ok "Swap de ${SWAP_SIZE} activo y persistente."
      mark_done swap
    else
      warn "No se pudo crear el swapfile; continúo bajo tu riesgo."
    fi
  fi
fi

# [P8] Techo de heap para esbuild/yarn: sin esto Node intenta usar toda la
# RAM del host (en LXC ve la del CT vía lxcfs, pero el margen es estrecho).
if (( MEM_MB < 6000 )); then
  NODE_HEAP_MB=$(( MEM_MB * 60 / 100 ))
  (( NODE_HEAP_MB < 1024 )) && NODE_HEAP_MB=1024
  NODE_OPTS="--max-old-space-size=${NODE_HEAP_MB}"
  info "NODE_OPTIONS acotado a ${NODE_HEAP_MB}MB de heap para el build."
else
  NODE_OPTS=""
fi

DISK_FREE_GB=$(df -BG --output=avail "${BC_PREFIX}/" 2>/dev/null | tail -1 | tr -dc '0-9')
if [[ -n "$DISK_FREE_GB" ]] && (( DISK_FREE_GB < 15 )); then
  warn "Solo ${DISK_FREE_GB}GB libres. Frappe + apps + node_modules piden ~12GB."
else
  ok "Disco libre: ${DISK_FREE_GB:-?}GB"
fi

# =============================================================================
#  ELECCIÓN DE ACCIÓN
# =============================================================================
# El menú se repite hasta que se elija instalar o salir: diagnóstico y
# desinstalación regresan a él en lugar de terminar el programa.
menu_principal
ok "Se instalará Frappe ${FRAPPE_VER} (${FRAPPE_BRANCH})."

# =============================================================================
#  LAS 11 PREGUNTAS  (único tramo interactivo)
# =============================================================================
# [Z3] Las 7 preguntas viven dentro de un bucle: si la confirmación final no
# es LISTO, se repiten todas desde el principio. Los bloques no se indentan
# a propósito: los delimitadores de heredoc deben quedar en la columna 0.
while :; do

phase "PARÁMETROS DE DESPLIEGUE (11 preguntas)"

# --- 1) Nombre de la empresa -------------------------------------------------
pantalla "Parámetros del despliegue  ·  1 de 11"
say "${YELLOW}Tras estas 11 preguntas, el resto es desatendido.${NC}\n\n"
say "${BOLD}1/11${NC} Nombre de la empresa (si es largo, el encabezado usa sus siglas): "
while :; do
  read -r EMPRESA
  EMPRESA="$(trim "$EMPRESA")"
  if (( ${#EMPRESA} < 2 )); then
    fail "Escribe al menos 2 caracteres."; say "     > "; continue
  fi
  case "$EMPRESA" in
    *[\\\'\"\`\$]*) fail "No admite comillas, backslash, backtick ni \$. Quítalos."; say "     > "; continue ;;
  esac
  break
done
# El banner de la empresa pasa a la cabecera de cada pantalla: se ve en las
# diez preguntas siguientes en lugar de aparecer y desaparecer aquí.

# --- 2) Usuario operativo ----------------------------------------------------
# En un servidor ya en uso suele existir un usuario administrativo en el grupo
# sudo. Se detecta y se ofrece como opción, para no crear otro innecesario.
SUDO_USERS="$(getent group sudo 2>/dev/null | cut -d: -f4 | tr ',' ' ' || true)"
SUDO_USERS="$(trim "${SUDO_USERS:-}")"
SUGERENCIA=""
if [[ -n "$SUDO_USERS" ]]; then
  for _u in $SUDO_USERS; do
    [[ "$_u" == "root" ]] && continue
    SUGERENCIA="$_u"; break
  done
fi
if [[ -n "$SUGERENCIA" ]]; then
  info "Usuarios con sudo detectados: ${SUDO_USERS}"
fi

pantalla "Parámetros del despliegue  ·  2 de 11"
[[ -n "$SUGERENCIA" ]] && say "  Usuarios con sudo detectados: ${BOLD}${SUDO_USERS}${NC}\n\n"
while :; do
  if [[ -n "$SUGERENCIA" ]]; then
  say "${BOLD}2/11${NC} Usuario operativo (ej: sysadmin; se crea si no existe) [${BOLD}${SUGERENCIA}${NC}]: "
else
  say "${BOLD}2/11${NC} Usuario operativo (ej: sysadmin; se crea si no existe): "
fi
  read -r NEW_USER
  NEW_USER="$(trim "$NEW_USER")"
  # Enter en blanco acepta el usuario administrativo ya existente.
  [[ -z "$NEW_USER" && -n "$SUGERENCIA" ]] && NEW_USER="$SUGERENCIA"
  if [[ ! "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{2,31}$ ]]; then
    fail "Nombre no válido. Usa 3-32 minúsculas, números, '-' o '_'."; continue
  fi
  case "$NEW_USER" in
    root|daemon|bin|sys|www-data|mysql|nobody|systemd-*|redis|nginx)
      fail "'${NEW_USER}' es un usuario reservado del sistema. Elige otro."; continue ;;
  esac
  if id "$NEW_USER" &>/dev/null; then
    warn "'${NEW_USER}' ya existe: se reutiliza, no se recrea."
  fi
  break
done

# --- 3) Contraseña del usuario operativo [F4] --------------------------------
# Se pregunta explícitamente: es la clave que usarás para 'sudo'. El acceso
# SSH seguirá siendo SÓLO por llave (PasswordAuthentication no).
pantalla "Parámetros del despliegue  ·  3 de 11"
if id "$NEW_USER" &>/dev/null; then
  say "\n${BOLD}3/11${NC} Contraseña de '${NEW_USER}', que ya existe (mín. 12 caracteres)\n"
  say "      Se le aplica la que escribas: la actual o una nueva.\n"
else
  say "\n${BOLD}3/11${NC} Contraseña del usuario nuevo '${NEW_USER}' (mín. 12 caracteres)\n"
  say "      Admite cualquier carácter, también comillas y espacios.\n"
fi
while :; do
  say "     Contraseña: "; read -rs OS_USER_PASS; say "\n"
  say "     Confirmar : "; read -rs OS_USER_PASS2; say "\n"
  if [[ "$OS_USER_PASS" != "$OS_USER_PASS2" ]]; then
    fail "No coinciden. Escríbela otra vez."; continue
  fi
  if (( ${#OS_USER_PASS} < 12 )); then
    fail "Mínimo 12 caracteres (tienes ${#OS_USER_PASS})."; continue
  fi
  # [v16.0.6] Cualquier carácter vale. 'chpasswd' parte por el PRIMER ':',
  # así que una contraseña con ':' se aplica entera; los espacios nunca
  # fueron un problema para chpasswd. La única imposible sería un salto de
  # línea, y 'read' no lo deja escribir.
  break
done
  if [[ "$OS_USER_PASS" != "$(trim "$OS_USER_PASS")" ]]; then
    warn "La contraseña empieza o termina con espacios: se acepta así."
    warn "Recuérdalo al escribirla: no se ven."
  fi
unset OS_USER_PASS2
ok "Contraseña del usuario aceptada (${#OS_USER_PASS} caracteres)."

# --- 4) Llaves públicas SSH ------------------------------------------------
# Al menos una es obligatoria: el acceso por contraseña queda desactivado y
# sin llave el operador se queda fuera del servidor.
pantalla "Parámetros del despliegue  ·  4 de 11"
say "\n${BOLD}4/11${NC} Llave pública SSH para '${NEW_USER}' (una sola línea)\n"
say "      Podrás añadir más después de cada una (máx. ${MAX_LLAVES_SSH}).\n"
SSH_PUBKEYS=(); SSH_HUELLAS=()
while :; do
  say "     > "
  read -r _llave
  _llave="$(trim "$_llave")"
  if [[ -z "$_llave" ]]; then
    (( ${#SSH_PUBKEYS[@]} > 0 )) && break
    fail "Hace falta al menos una llave: sin ella te quedas fuera del servidor."; continue
  fi
  if [[ ! "$_llave" =~ ^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp[0-9]+|sk-(ssh-ed25519|ecdsa-sha2-nistp256))@?[a-z0-9.-]*[[:space:]]+[A-Za-z0-9+/=]{20,}([[:space:]].*)?$ ]]; then
    fail "No es una llave pública. Debe empezar por ssh-ed25519, ssh-rsa o ecdsa-sha2-..."
    fail "No pegues la llave PRIVADA ni un archivo .pem."
    continue
  fi
  # Validación real con ssh-keygen (mejor que una regex).
  # OJO: se usa un archivo temporal, NO 'printf | ssh-keygen'. Con pipefail,
  # si el lector cierra la tubería antes de leer, printf recibe SIGPIPE y
  # una llave perfectamente válida sería rechazada. Es la misma familia de
  # error que el 'tr | head' que rompió la v1.
  KEY_FP=""
  if command -v ssh-keygen >/dev/null 2>&1; then
    KEY_TMP="$(mktemp)"
    printf '%s\n' "$_llave" > "$KEY_TMP"
    if KEY_FP="$(ssh-keygen -l -f "$KEY_TMP" 2>/dev/null)"; then
      rm -f "$KEY_TMP"
    else
      rm -f "$KEY_TMP"
      fail "ssh-keygen rechaza la llave: está truncada o mal pegada. Pégala de nuevo."; continue
    fi
  fi
  _dup=0
  for _k in "${SSH_PUBKEYS[@]}"; do
    if [[ "$_k" == "$_llave" ]]; then _dup=1; break; fi
  done
  if (( _dup )); then
    warn "Esa llave ya está en la lista."
  else
    SSH_PUBKEYS+=("$_llave")
    # "256 SHA256:xxxx comentario (ED25519)" -> "ED25519 SHA256:xxxx"
    if [[ -n "$KEY_FP" ]]; then
      _tipo="${KEY_FP##*(}"; _tipo="${_tipo%)}"
      _huella="${KEY_FP#* }"; _huella="${_huella%% *}"
      SSH_HUELLAS+=("${_tipo} ${_huella}")
      ok "Llave ${#SSH_PUBKEYS[@]} válida: ${KEY_FP}"
    else
      SSH_HUELLAS+=("sin verificar (falta ssh-keygen)")
      warn "Llave ${#SSH_PUBKEYS[@]} aceptada sin verificar: no hay ssh-keygen."
    fi
  fi
  if (( ${#SSH_PUBKEYS[@]} >= MAX_LLAVES_SSH )); then
    info "Tope de ${MAX_LLAVES_SSH} llaves alcanzado."
    break
  fi
  say "     ¿Añadir otra llave? [s/N]: "
  read -r _r || _r=""
  case "$(trim "${_r,,}")" in
    s|si|sí) continue ;;
    *) break ;;
  esac
done
unset _llave _k _dup _tipo _huella _r

# --- 5) Puerto SSH -----------------------------------------------------------
pantalla "Parámetros del despliegue  ·  5 de 11"
while :; do
  say "\n${BOLD}5/11${NC} Puerto SSH nuevo (ej: 2222; el 22 se cerrará): "
  read -r SSH_PORT
  SSH_PORT="$(trim "$SSH_PORT")"
  if [[ ! "$SSH_PORT" =~ ^[0-9]+$ ]] || (( SSH_PORT < 1024 || SSH_PORT > 65535 )); then
    fail "Puerto no válido. Usa un número entre 1024 y 65535."; continue
  fi
  # Puertos que Frappe, MariaDB y Nginx ya usan.
  case "$SSH_PORT" in
    3306|8000|9000|11000|12000|13000|6379)
      fail "El puerto ${SSH_PORT} lo usa la pila de Frappe. Elige otro."; continue ;;
  esac
  # Si el puerto ya está escuchando puede ser NUESTRO propio sshd en una
  # reanudación: rechazarlo dejaría el script en un bucle infinito.
  if ss -H -tln 2>/dev/null | grep -q ":${SSH_PORT}[[:space:]]"; then
    if grep -qs "^Port ${SSH_PORT}$" "${ETC}/ssh/sshd_config.d/99-custom.conf"; then
      info "El puerto ${SSH_PORT} ya es el sshd de este script (reanudación)."
    else
      fail "El puerto ${SSH_PORT} lo ocupa otro servicio. Elige otro."; continue
    fi
  fi
  break
done

# --- 6) Password de root de MariaDB ------------------------------------------
pantalla "Parámetros del despliegue  ·  6 de 11"
say "\n${BOLD}6/11${NC} Contraseña de 'root' en MariaDB (mín. 12 caracteres)\n"
say "      Admite cualquier carácter, también comillas y espacios.\n"
while :; do
  say "     Contraseña: "; read -rs DB_ROOT_PASS; say "\n"
  say "     Confirmar : "; read -rs DB_ROOT_PASS2; say "\n"
  if [[ "$DB_ROOT_PASS" != "$DB_ROOT_PASS2" ]]; then
    fail "No coinciden. Escríbela otra vez."; continue
  fi
  if (( ${#DB_ROOT_PASS} < 12 )); then
    fail "Mínimo 12 caracteres (tienes ${#DB_ROOT_PASS})."; continue
  fi
  # [v16.0.6] Cualquier carácter vale: el SQL entra por sql_quote y el .env
  # por sh_quote. La conexión se hace con  mariadb -p"$DB_ROOT_PASS"  (un
  # argumento entrecomillado), que nunca reinterpreta el contenido.
  break
done
  if [[ "$DB_ROOT_PASS" != "$(trim "$DB_ROOT_PASS")" ]]; then
    warn "La contraseña empieza o termina con espacios: se acepta así."
    warn "Recuérdalo al escribirla: no se ven."
  fi
unset DB_ROOT_PASS2
ok "Contraseña de MariaDB aceptada (${#DB_ROOT_PASS} caracteres)."

# --- 7) Zona horaria ---------------------------------------------------------
pantalla "Parámetros del despliegue  ·  7 de 11"
say "\n${BOLD}7/11${NC} Zona horaria [${BOLD}America/Managua${NC}]: "
while :; do
  read -r TZ_IN
  TZ_IN="$(trim "$TZ_IN")"
  if [[ -z "$TZ_IN" ]]; then
    TIMEZONE="America/Managua"; break
  fi
  if [[ -f "/usr/share/zoneinfo/${TZ_IN}" ]]; then
    TIMEZONE="$TZ_IN"; break
  fi
  fail "Zona horaria desconocida: '${TZ_IN}'."
  fail "Prueba America/Managua, Europe/Madrid o UTC. (Enter = America/Managua)"
  say "     > "
done
ok "Zona horaria: ${TIMEZONE}"

# --- 8) Contraseña del Administrator de Frappe [F4] -------------------------
pantalla "Parámetros del despliegue  ·  8 de 11"
say "\n${BOLD}8/11${NC} Contraseña de 'Administrator' en Frappe (mín. 12 caracteres)\n"
say "      Admite cualquier carácter, también comillas y espacios.\n"
while :; do
  say "     Contraseña: "; read -rs ADMIN_PASS; say "\n"
  say "     Confirmar : "; read -rs ADMIN_PASS2; say "\n"
  if [[ "$ADMIN_PASS" != "$ADMIN_PASS2" ]]; then
    fail "No coinciden. Escríbela otra vez."; continue
  fi
  if (( ${#ADMIN_PASS} < 12 )); then
    fail "Mínimo 12 caracteres (tienes ${#ADMIN_PASS})."; continue
  fi
  # [v16.0.6] Cualquier carácter vale: viaja en el array NS_ARGS, que se
  # expande como "${NS_ARGS[@]}" y llega a bench como un argumento exacto,
  # sin pasar por ningún shell intermedio ni por eval.
  break
done
  if [[ "$ADMIN_PASS" != "$(trim "$ADMIN_PASS")" ]]; then
    warn "La contraseña empieza o termina con espacios: se acepta así."
    warn "Recuérdalo al escribirla: no se ven."
  fi
unset ADMIN_PASS2
ok "Contraseña de Administrator aceptada (${#ADMIN_PASS} caracteres)."

# --- 9) Nombre del sitio -----------------------------------------------------
pantalla "Parámetros del despliegue  ·  9 de 11"
while :; do
  say "\n${BOLD}9/11${NC} Nombre del sitio (ej: misitio.com): "
  read -r SITE_NAME
  SITE_NAME="$(trim "$SITE_NAME")"
  SITE_NAME="${SITE_NAME,,}"                    # a minúsculas (Bash 4+)
  SITE_NAME="${SITE_NAME#http://}"              # tolera que peguen una URL
  SITE_NAME="${SITE_NAME#https://}"
  SITE_NAME="${SITE_NAME%%/*}"
  if [[ "$SITE_NAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] && (( ${#SITE_NAME} <= 60 )); then
    break
  fi
  fail "Nombre no válido. Usa minúsculas, números, puntos y guiones."
done

# --- 10) Aplicaciones a instalar ---------------------------------------------
# El menú se CONSTRUYE con las apps que existen para la rama elegida. Antes
# estaba escrito a mano con las cuatro de Frappe 16, así que al instalar la 13
# ofrecía HRMS y Lending, que no tienen rama en esa versión: el despliegue
# llegaba hasta 'bench get-app' y fallaba allí, 40 minutos después.
pantalla "Parámetros del despliegue  ·  10 de 11"
say "${BOLD}10/11${NC} ¿Qué aplicaciones quieres instalar? (Frappe ${FRAPPE_VER})\n\n"

OPC_ETIQ=(); OPC_VAL=()
_opc_app() { OPC_ETIQ+=("$1"); OPC_VAL+=("$2"); }

_opc_app "Todas: $(apps_bonitas "$APPS_DISPONIBLES")   ${BOLD}(recomendado)${NC}" "$APPS_DISPONIBLES"

# "Sin Wiki" sólo tiene sentido si Wiki está y queda más de una app detrás.
APPS_SIN_WIKI=""
for _a in $APPS_DISPONIBLES; do
  [[ "$_a" == "wiki" ]] && continue
  APPS_SIN_WIKI+="${_a} "
done
APPS_SIN_WIKI="$(trim "$APPS_SIN_WIKI")"
if [[ "$APPS_SIN_WIKI" != "$APPS_DISPONIBLES" && "$APPS_SIN_WIKI" == *" "* ]]; then
  _opc_app "Sin Wiki: $(apps_bonitas "$APPS_SIN_WIKI")" "$APPS_SIN_WIKI"
fi
for _a in $APPS_DISPONIBLES; do
  _opc_app "Sólo $(app_nombre "$_a")" "$_a"
done
_opc_app "Ninguna: sólo el framework Frappe" ""

for _i in "${!OPC_ETIQ[@]}"; do
  say "      ${BOLD}$((_i+1))${NC}) ${OPC_ETIQ[$_i]}\n"
done
while :; do
  say "\n      > "
  read -r APPS_OPT
  APPS_OPT="$(trim "$APPS_OPT")"
  [[ -z "$APPS_OPT" ]] && APPS_OPT=1
  if [[ "$APPS_OPT" =~ ^[0-9]+$ ]] && (( APPS_OPT >= 1 && APPS_OPT <= ${#OPC_ETIQ[@]} )); then
    APPS_SEL="${OPC_VAL[$((APPS_OPT-1))]}"
    break
  fi
  fail "Elige un número del 1 al ${#OPC_ETIQ[@]}."
done
# HRMS depende de ERPNext: Frappe no lo instala sin él.
case " ${APPS_SEL} " in
  *" hrms "*)
    case " ${APPS_SEL} " in
      *" erpnext "*) ;;
      *) warn "HRMS requiere ERPNext: se añade automáticamente."
         APPS_SEL="erpnext ${APPS_SEL}" ;;
    esac ;;
esac
ok "Aplicaciones: ${APPS_SEL:-(sólo el framework)}"

# --- 11) HTTPS [H1] ------------------------------------------------------------
# Se aplica al final (FASE 7.6), cuando Nginx ya sirve el sitio. Lo mismo se
# puede hacer después con '--https' o con la opción 6 del menú.
pantalla "Parámetros del despliegue  ·  11 de 11"
say "${BOLD}11/11${NC} ¿Cómo se entrará al sitio ${BOLD}${SITE_NAME}${NC}?\n\n"
say "      ${BOLD}1${NC}) HTTP, sin certificado, como hasta ahora   ${BOLD}(Enter)${NC}\n"
say "      ${BOLD}2${NC}) HTTPS con Let's Encrypt: certificado válido y gratuito.\n"
say "         Requiere que ${SITE_NAME} sea un dominio público que apunte a este\n"
say "         servidor, con los puertos 80 y 443 abiertos desde internet.\n"
say "      ${BOLD}3${NC}) HTTPS autofirmado: cifrado sin dominio público. El navegador\n"
say "         avisará la primera vez, porque no lo firma una entidad externa.\n\n"
say "      Se puede cambiar después: bash $0 --https\n"
HTTPS_MODO=""; HTTPS_EMAIL=""
while :; do
  say "\n      > "
  read -r _https_op || _https_op=1
  case "$(trim "$_https_op")" in
    ""|1) HTTPS_MODO="http" ;;
    2) if _https_nombre_publico "$SITE_NAME"; then
         HTTPS_MODO="letsencrypt"
       else
         fail "'${SITE_NAME}' no es un dominio público: Let's Encrypt no emite para él."
         fail "Elige el autofirmado (3), o repite las preguntas con otro nombre de sitio."
         continue
       fi ;;
    3) HTTPS_MODO="autofirmado" ;;
    *) fail "Elige 1, 2 o 3."; continue ;;
  esac
  break
done
if [[ "$HTTPS_MODO" == "letsencrypt" ]]; then
  say "\n      Correo para avisos de Let's Encrypt (Enter = sin correo): "
  while :; do
    read -r HTTPS_EMAIL || HTTPS_EMAIL=""
    HTTPS_EMAIL="$(trim "$HTTPS_EMAIL")"
    if [[ -z "$HTTPS_EMAIL" || "$HTTPS_EMAIL" =~ ^[^[:space:]@\'\"]+@[^[:space:]@\'\"]+\.[^[:space:]@\'\"]+$ ]]; then
      break
    fi
    fail "Correo no válido."; say "      > "
  done
fi
unset _https_op
case "$HTTPS_MODO" in
  letsencrypt) HTTPS_ETIQ="HTTPS · Let's Encrypt${HTTPS_EMAIL:+ (${HTTPS_EMAIL})}" ;;
  autofirmado) HTTPS_ETIQ="HTTPS · autofirmado (${HTTPS_DIAS_AUTOFIRMADO} días)" ;;
  *)           HTTPS_ETIQ="HTTP, sin certificado" ;;
esac
ok "Acceso web: ${HTTPS_ETIQ}"
# La barra de progreso gana el paso del certificado sólo si hace falta.
construir_pasos

# --- Derivados ---------------------------------------------------------------
USER_HOME="${HOMEBASE}/${NEW_USER}"
BENCH_DIR="${USER_HOME}/frappe-bench"
CRED_FILE="${ROOTDIR}/bashcore-credenciales-${SITE_NAME}.txt"

# [C5]+[F4] Las contraseñas ahora las define el usuario, así que NO se
# guardan en disco: el archivo sólo conserva los metadatos del despliegue.
umask 077
cat > "$CRED_FILE" <<CRED
# bashcore-frappe16 :: despliegue $(date -Is)
# Las contraseñas las definiste tú y NO se almacenan aquí a propósito.
EMPRESA='${EMPRESA}'
SITE_NAME='${SITE_NAME}'
SSH_PORT='${SSH_PORT}'
NEW_USER='${NEW_USER}'
BENCH_DIR='${BENCH_DIR}'
HTTPS_MODO='${HTTPS_MODO}'
# Usuario de la aplicación: Administrator (con la contraseña que indicaste)
CRED
chmod 600 "$CRED_FILE"
umask 022
ok "Metadatos del despliegue en ${CRED_FILE} (0600, sin contraseñas)."

# --- Resumen y confirmación única -------------------------------------------
pantalla ""
tabla_abre
tabla_titulo "RESUMEN DE LA OPERACIÓN"
tabla_sep
tabla_fila "Empresa"          "${EMPRESA}"
tabla_fila "Sistema"          "$(so_actual)"
if [[ "$ARCH" == "arm64" ]]; then   # [ARM]
  tabla_fila "Arquitectura"   "arm64${ARM_PLACA:+ · ${ARM_PLACA}}"
fi
tabla_fila "Frappe"           "${FRAPPE_BRANCH}"
tabla_fila "Aplicaciones"     "$(apps_bonitas "${APPS_SEL}")"
tabla_fila "Sitio"            "${SITE_NAME}"
tabla_fila "Acceso web"       "${HTTPS_ETIQ}"
tabla_sep
tabla_fila "Usuario operativo" "${NEW_USER}"
tabla_fila "Puerto SSH"       "${SSH_PORT}   (el 22 quedará CERRADO)"
tabla_fila "Autenticación"    "sólo llave pública (password OFF, root OFF)"
tabla_fila "Llaves SSH"       "${#SSH_PUBKEYS[@]}"
for _i in "${!SSH_HUELLAS[@]}"; do
  tabla_fila "  $((_i+1))"          "${SSH_HUELLAS[$_i]}"
done
tabla_fila "Zona horaria"     "${TIMEZONE}"
tabla_sep
tabla_fila "MariaDB"          "${MARIADB_VERSION}, bind 127.0.0.1"
tabla_fila "Node / Python"    "${NODE_VERSION} / ${PYTHON_VERSION}"
tabla_fila "Bench"            "${BENCH_DIR}"
tabla_fila "Contraseñas"      "las tuyas (no se guardan en disco)"
tabla_fila "Metadatos"        "${CRED_FILE}"
tabla_cierra
say "
$(echo -e "${RED}${BOLD}ADVERTENCIA CRÍTICA${NC}")
  1) SSH se moverá al puerto ${SSH_PORT}. Ábrelo en el firewall de tu
     proveedor (Security Group / Cloud Firewall) ANTES de continuar.
  2) NO cierres esta sesión hasta validar el acceso nuevo en otra terminal.
  3) El login por contraseña y el login directo de root quedan desactivados.

"
# [Z3] LISTO arranca. SALIR termina. Cualquier otra cosa repite todo.
say "Escribe ${BOLD}LISTO${NC} para iniciar, o ${BOLD}SALIR${NC} para terminar: "
read -r CONFIRM || CONFIRM="SALIR"
CONFIRM="$(trim "$CONFIRM")"
CONFIRM="${CONFIRM^^}"
case "$CONFIRM" in
  LISTO)
    ok "Confirmado. Comienza el despliegue."
    # El detalle va sólo al log: sin este aviso, la pantalla parecería muerta
    # durante los primeros minutos de 'apt'.
    pantalla "Desplegando Frappe ${FRAPPE_VER}"
    say "  Iniciando. El detalle completo queda en ${LOG_FILE}\n"
    say "  En pantalla verás sólo la barra de progreso y los avisos.\n\n"
    break ;;
  SALIR|EXIT|CANCELAR|Q)
    warn "Operación cancelada. No se ha modificado nada."
    exit 0 ;;
  *)
    warn "No escribiste LISTO: repetimos las 11 preguntas desde el principio."
    warn "(escribe SALIR en la confirmación si quieres terminar)"
    say "\n"
    continue ;;
esac
echo "### Confirmado. Despliegue desatendido iniciado: $(date -Is) ###"




done

# Latido: repinta la tarjeta cada 3 s durante todo el despliegue, incluidas
# las fases largas de root (apt, MariaDB), para que nunca parezca detenido.
INICIO_GLOBAL="$(date +%s)"
TICKER_PID=""
ticker_on() {
  (( HAVE_TTY == 1 )) || return 0
  ( while :; do
      render_card $(( ($(date +%s) - INICIO_GLOBAL) / 60 ))
      sleep 3
    done ) &
  TICKER_PID=$!
}
ticker_off() { [[ -n "${TICKER_PID:-}" ]] && kill "$TICKER_PID" 2>/dev/null; TICKER_PID=""; }
trap 'ticker_off' EXIT
ticker_on

# --- [F5] Dependencias: se listan las que faltan y se pide confirmación ----
# Herramientas sin las que el script no puede trabajar. Formato "comando:paquete".
DEPS=(
  "awk:mawk" "sed:sed" "grep:grep" "dpkg:dpkg" "systemctl:systemd"
  "curl:curl" "wget:wget" "git:git" "sudo:sudo" "ss:iproute2"
  "gpg:gnupg" "fuser:psmisc" "getent:libc-bin"
)
MISSING_CMDS=(); MISSING_PKGS=()
for pair in "${DEPS[@]}"; do
  dcmd="${pair%%:*}"; dpkgname="${pair##*:}"
  if ! command -v "$dcmd" >/dev/null 2>&1; then
    MISSING_CMDS+=("$dcmd")
    # Evitamos duplicados en la lista de paquetes.
    case " ${MISSING_PKGS[*]-} " in *" ${dpkgname} "*) ;; *) MISSING_PKGS+=("$dpkgname") ;; esac
  fi
done   # cierra SÓLO la detección: sin esto, la instalación y la verificación
       # de ramas se repetían una vez por cada dependencia comprobada.

avance dep RUN
if (( ${#MISSING_CMDS[@]} == 0 )); then
  ok "Dependencias básicas presentes (${#DEPS[@]} comprobadas)."
else
  # [Z2] Sin preguntas: se instalan y se informa de cada paso.
  info "Faltan estas herramientas: ${MISSING_CMDS[*]}"
  info "Instalando automáticamente: ${MISSING_PKGS[*]}"
  actividad "instalando ${MISSING_PKGS[*]}"
  if ! command -v apt-get >/dev/null 2>&1; then
    fail "No existe apt-get: este script requiere Debian/Ubuntu."
    exit 1
  fi
  info "  paso 1/2 · actualizando el índice de paquetes (apt-get update)"
  actividad "actualizando el índice de paquetes"
  apt_do update
  info "  paso 2/2 · instalando ${#MISSING_PKGS[@]} paquete(s)"
  actividad "instalando ${MISSING_PKGS[*]}"
  apt_do install -y "${MISSING_PKGS[@]}"
  STILL=()
  for dcmd in "${MISSING_CMDS[@]}"; do
    command -v "$dcmd" >/dev/null 2>&1 || STILL+=("$dcmd")
  done
  if (( ${#STILL[@]} > 0 )); then
    fail "Siguen faltando tras la instalación: ${STILL[*]}"
    fail "Revisa tus repositorios apt y relanza."
    exit 1
  fi
  ok "Dependencias instaladas y verificadas: ${MISSING_PKGS[*]}"
fi

# --- [Z4] Red y ramas: se comprueba ANTES de invertir 20 minutos -----------
actividad "verificando el acceso a GitHub"
info "Comprobando acceso a GitHub y existencia de las ramas..."
RAMAS_MAL=""
if command -v git >/dev/null 2>&1; then
  for rb in "frappe/frappe:${FRAPPE_BRANCH}" "frappe/erpnext:${FRAPPE_BRANCH}" \
            "frappe/hrms:${FRAPPE_BRANCH}" "frappe/lending:${FRAPPE_BRANCH}" \
            "frappe/wiki:master"; do
    repo="${rb%%:*}"; rama="${rb##*:}"
    if GIT_TERMINAL_PROMPT=0 timeout 45 git ls-remote --heads \
         "https://github.com/${repo}.git" "$rama" 2>/dev/null | grep -q .; then
      ok "  ${repo} · rama ${rama}"
    else
      warn "  ${repo} · rama ${rama}: NO responde o no existe"
      RAMAS_MAL="${RAMAS_MAL} ${repo}#${rama}"
    fi
  done
  if [[ -n "$RAMAS_MAL" ]]; then
    warn "Repositorios con problemas:${RAMAS_MAL}"
    warn "Si es el núcleo (frappe/frappe), 'bench init' fallará seguro."
    warn "Comprueba DNS y salida a internet del contenedor:"
    warn "    getent hosts github.com && curl -I https://github.com"
    case "$RAMAS_MAL" in
      *"frappe/frappe"*)
        fail "Sin acceso al repositorio del núcleo no tiene sentido continuar."
        exit 1 ;;
    esac
  fi
else
  warn "git no disponible todavía; se omite la comprobación de ramas."
fi
avance dep OK

# --- [A4] ¿Hay wheels para la versión de Python elegida? --------------------
# Sin wheel precompilado, pip/uv compilan desde fuente: minutos de gcc y
# picos de RAM. Se comprueba ANTES de empezar, consultando PyPI.
verificar_wheels() {
  local ver="$1" faltan=""
  command -v python3 >/dev/null 2>&1 || return 0
  faltan="$(python3 - "$ver" <<'PYEOF' 2>/dev/null || true
import json, sys, urllib.request
ver = sys.argv[1].replace(".", "")
tag = "cp" + ver
faltan = []
for p in ("gevent","cryptography","lxml","pillow","rapidfuzz","cffi","psutil"):
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{p}/json", timeout=8) as r:
            files = [f["filename"] for f in json.load(r)["urls"]]
        universal = any(f.endswith("py3-none-any.whl") or "abi3" in f for f in files)
        if not (universal or any(tag in f and f.endswith(".whl") for f in files)):
            faltan.append(p)
    except Exception:
        pass   # sin red: no bloqueamos el despliegue por esto
print(" ".join(faltan))
PYEOF
)"
  printf '%s' "$faltan"
}

info "Comprobando wheels precompilados para Python ${PYTHON_VERSION}..."
SIN_WHEEL="$(verificar_wheels "$PYTHON_VERSION")"
if [[ -z "$SIN_WHEEL" ]]; then
  ok "Los paquetes con extensiones C tienen wheel para Python ${PYTHON_VERSION}."
else
  warn "Sin wheel para Python ${PYTHON_VERSION}:${SIN_WHEEL}"
  warn "Se compilarían desde fuente: mucho tiempo de CPU y picos de RAM."
  info "Se mantiene Python ${PYTHON_VERSION} (tu guía lo exige)."
  info "Si la instalación fallara por esto, relanza con: --python-version 3.12"
  info "El script ya reintenta solo con 3.12 como tercer intento."
fi



export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
# Con la pantalla ocupada por la tarjeta, un prompt sería invisible: se cierra
# la entrada del script completo y se neutraliza todo lo que use /dev/tty.
exec 0</dev/null
export GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true SSH_ASKPASS=/bin/true
export SUDO_ASKPASS=/bin/false PIP_NO_INPUT=1 CI=1

mkdir -p "${ETC}/needrestart/conf.d"
echo '$nrconf{restart} = "a";' > "${ETC}/needrestart/conf.d/99-bashcore.conf"

# =============================================================================
#  FASE 1: HARDENING DEL SISTEMA OPERATIVO  (CIS 1.9, 5.2)
# =============================================================================
avance ssh RUN
actividad "endureciendo el sistema y SSH"
phase "FASE 1: HARDENING DEL SISTEMA OPERATIVO"

if is_done fase1_update; then
  skip "Actualización del sistema"
else
  info "Actualizando catálogo y parches de seguridad (CIS 1.9)..."
  apt_do update
  apt_do -y upgrade
  ok "Sistema actualizado."
  mark_done fase1_update
fi

# --- [P5] Paquetes que las plantillas LXC de Proxmox suelen NO traer -------
if is_done fase1_base; then
  skip "Paquetes base y locale"
else
  info "Instalando paquetes base (las plantillas LXC vienen mínimas)..."
  apt_do install -y sudo openssh-server ca-certificates curl wget gnupg \
                    locales tzdata lsb-release procps psmisc iproute2 less nano \
                    screen coreutils
  ok "Paquetes base presentes."

  # [P4] Locale UTF-8. Las plantillas LXC arrancan en POSIX/C y tanto bench
  # como Frappe fallan al procesar acentos, ñ o símbolos de moneda.
  info "Configurando locale UTF-8..."
  if ! locale -a 2>/dev/null | grep -qiE 'en_US\.utf-?8'; then
    if [[ -f "${ETC}/locale.gen" ]]; then
      sed -i 's/^# *en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' "${ETC}/locale.gen" || true
    else
      echo "en_US.UTF-8 UTF-8" > "${ETC}/locale.gen"
    fi
    locale-gen en_US.UTF-8 >/dev/null 2>&1 || warn "locale-gen falló; uso C.UTF-8."
  fi
  # C.UTF-8 existe siempre en Ubuntu y no necesita generación: es el respaldo.
  if command -v update-locale >/dev/null 2>&1; then
    update-locale LANG=en_US.UTF-8 LC_ALL= 2>/dev/null || update-locale LANG=C.UTF-8 2>/dev/null || true
  fi
  ok "Locale configurado: $(locale -a 2>/dev/null | grep -icE 'utf-?8' || echo 0) locales UTF-8 disponibles."
  mark_done fase1_base
fi
# El resto del script (y bench) heredan un locale sano.
export LANG="${LANG:-C.UTF-8}"

if is_done fase1_timezone; then
  skip "Zona horaria"
else
  info "Fijando zona horaria en ${TIMEZONE} (vital para logs de auditoría)..."
  # [P2] En un CT, timedatectl falla ("Failed to connect to bus" / "System has
  # not been booted with systemd"): el reloj lo controla el host. La zona
  # horaria sí es local al contenedor y se fija con el symlink + /etc/timezone.
  if timedatectl set-timezone "$TIMEZONE" 2>/dev/null; then
    ok "Zona horaria aplicada vía timedatectl."
  else
    warn "timedatectl no disponible (normal en LXC): uso el método directo."
    if [[ -f "/usr/share/zoneinfo/${TIMEZONE}" ]]; then
      ln -sf "/usr/share/zoneinfo/${TIMEZONE}" "${ETC}/localtime"
      echo "$TIMEZONE" > "${ETC}/timezone"
      ok "Zona horaria aplicada vía /etc/localtime + /etc/timezone."
    else
      warn "No existe /usr/share/zoneinfo/${TIMEZONE}; ¿falta el paquete tzdata?"
    fi
  fi
  (( IS_CT )) && info "En un contenedor, la hora la fija el sistema anfitrión."
  ok "Hora del servidor: $(date 2>/dev/null || echo '?')"
  mark_done fase1_timezone
fi

# --- 1.1 Usuario operativo: crear SÓLO si no existe [F6] ---------------------
if is_done fase1_usuario; then
  skip "Usuario operativo '${NEW_USER}'"
else
  if id "$NEW_USER" &>/dev/null; then
    info "El usuario '${NEW_USER}' YA EXISTE: no se recrea; paso a validarlo."

    # a) Home real (puede no ser /home/<usuario>).
    REAL_HOME="$(getent passwd "$NEW_USER" | cut -d: -f6 || true)"
    if [[ -n "$REAL_HOME" && "${BC_PREFIX}${REAL_HOME}" != "$USER_HOME" ]]; then
      warn "Su home es '${REAL_HOME}', no '${USER_HOME#"$BC_PREFIX"}'. Uso el real."
      USER_HOME="${BC_PREFIX}${REAL_HOME}"
      BENCH_DIR="${USER_HOME}/frappe-bench"
      ENV_FILE="${USER_HOME}/.bashcore.env"
    fi
    if [[ ! -d "$USER_HOME" ]]; then
      warn "El home '${USER_HOME}' no existe; lo creo."
      mkdir -p "$USER_HOME"
      chown "${NEW_USER}:${NEW_USER}" "$USER_HOME"
    fi
    ok "Home validado: ${USER_HOME}"

    # b) Shell utilizable: con nologin/false, 'su - usuario' fallaría.
    USER_SHELL="$(getent passwd "$NEW_USER" | cut -d: -f7 || true)"
    case "$USER_SHELL" in
      */nologin|*/false|"")
        warn "Su shell es '${USER_SHELL}': lo cambio a /bin/bash para poder usar bench."
        usermod -s /bin/bash "$NEW_USER"
        ok "Shell ajustado a /bin/bash." ;;
      *) ok "Shell válido: ${USER_SHELL}" ;;
    esac

    # c) Cuenta no bloqueada (un '!' delante del hash impide sudo).
    if passwd -S "$NEW_USER" 2>/dev/null | awk '{print $2}' | grep -q '^L'; then
      warn "La cuenta está bloqueada; se desbloquea al fijar la contraseña."
    fi
  else
    info "Creando usuario operativo '${NEW_USER}'..."
    adduser --disabled-password --gecos "" "$NEW_USER"
    ok "Usuario '${NEW_USER}' creado."
  fi

  # d) Grupo sudo: se valida y sólo se agrega si falta.
  if ! getent group sudo >/dev/null 2>&1; then
    warn "No existe el grupo 'sudo'; lo creo."
    groupadd sudo
  fi
  if id -nG "$NEW_USER" 2>/dev/null | tr ' ' '\n' | grep -qx sudo; then
    ok "'${NEW_USER}' ya pertenece al grupo sudo (no se modifica)."
  else
    info "Agregando '${NEW_USER}' al grupo sudo..."
    usermod -aG sudo "$NEW_USER"
    ok "Agregado al grupo sudo."
  fi

  # e) Contraseña: la que indicaste en la pregunta 3/11.
  if printf '%s:%s\n' "$NEW_USER" "$OS_USER_PASS" | chpasswd; then
    ok "Contraseña de '${NEW_USER}' establecida."
  else
    fail "No se pudo establecer la contraseña de '${NEW_USER}'."
    exit 1
  fi

  ok "Grupos de ${NEW_USER}: $(id -nG "$NEW_USER" 2>/dev/null || echo '?')"
  mark_done fase1_usuario
fi

# --- 1.1b Reafirmación en CADA ejecución ------------------------------------
# La contraseña y la pertenencia a sudo NO se saltan por checkpoint: son datos
# que el operador acaba de escribir en las preguntas y deben quedar vigentes
# aunque el paso de creación del usuario ya estuviera completado.
if id "$NEW_USER" &>/dev/null; then
  if printf '%s:%s\n' "$NEW_USER" "$OS_USER_PASS" | chpasswd; then
    ok "Contraseña de '${NEW_USER}' vigente (la de la pregunta 3/11)."
  else
    warn "No se pudo fijar la contraseña de '${NEW_USER}'."
  fi
  if id -nG "$NEW_USER" 2>/dev/null | tr ' ' '\n' | grep -qx sudo; then
    ok "Pertenencia al grupo sudo validada."
  else
    warn "No estaba en el grupo sudo; lo agrego."
    usermod -aG sudo "$NEW_USER"
  fi
else
  fail "El usuario '${NEW_USER}' no existe y no pudo crearse."
  exit 1
fi

# --- 1.2 Migración de llaves SSH (antes de tocar sshd) ----------------------
if is_done fase1_llaves; then
  skip "Migración de llaves SSH"
  # Las llaves de la pregunta 4/11 se aplican aunque el paso esté completado:
  # si en esta ejecución se añadió una, el checkpoint no debe dejarla fuera.
  AUTH_KEYS="${USER_HOME}/.ssh/authorized_keys"
  if [[ -f "$AUTH_KEYS" ]]; then
    _nuevas=0
    for _k in "${SSH_PUBKEYS[@]}"; do
      if ! grep -qxF -- "$_k" "$AUTH_KEYS" 2>/dev/null; then
        printf '%s\n' "$_k" >> "$AUTH_KEYS"; _nuevas=$((_nuevas+1))
      fi
    done
    if (( _nuevas > 0 )); then
      chown "${NEW_USER}:${NEW_USER}" "$AUTH_KEYS"; chmod 600 "$AUTH_KEYS"
      ok "authorized_keys: ${_nuevas} llave(s) nueva(s) añadida(s)."
    fi
  fi
else
  info "Instalando authorized_keys de '${NEW_USER}'..."
  install -d -m 700 -o "$NEW_USER" -g "$NEW_USER" "${USER_HOME}/.ssh"
  AUTH_KEYS="${USER_HOME}/.ssh/authorized_keys"
  touch "$AUTH_KEYS"
  # Idempotente: no duplicamos las llaves que ya estén.
  for _k in "${SSH_PUBKEYS[@]}"; do
    if ! grep -qxF -- "$_k" "$AUTH_KEYS" 2>/dev/null; then
      printf '%s\n' "$_k" >> "$AUTH_KEYS"
    fi
  done
  # Heredamos las llaves de root como red de seguridad.
  if [[ -s "${ROOTDIR}/.ssh/authorized_keys" ]]; then
    cat "${ROOTDIR}/.ssh/authorized_keys" >> "$AUTH_KEYS"
    sort -u "$AUTH_KEYS" -o "$AUTH_KEYS"
    info "Llaves de root heredadas al nuevo usuario."
  fi
  chown -R "${NEW_USER}:${NEW_USER}" "${USER_HOME}/.ssh"
  chmod 700 "${USER_HOME}/.ssh"; chmod 600 "$AUTH_KEYS"
  KEY_COUNT=$(grep -c . "$AUTH_KEYS" || true)
  if (( KEY_COUNT == 0 )); then
    fail "authorized_keys quedó vacío: te quedarías fuera del servidor. Aborto."
    exit 1
  fi
  ok "authorized_keys con ${KEY_COUNT} llave(s), permisos 600."
  mark_done fase1_llaves
fi

# --- 1.3 Endurecimiento de SSHD (CIS 5.2.x) ---------------------------------
if is_done fase1_sshd; then
  skip "Hardening de SSHD"
else
  info "Escribiendo ${ETC}/ssh/sshd_config.d/99-custom.conf ..."
  mkdir -p "${ETC}/ssh/sshd_config.d"
  cat > "${ETC}/ssh/sshd_config.d/99-custom.conf" <<SSHCONF
# ==========================================================
#  Hardening SSH - CIS Ubuntu 24.04 Benchmark (5.2.x)
#  Generado por bashcore-frappe16 v2.0 el $(date -Is)
# ==========================================================

# Puerto no estándar: elimina el 99% del ruido de bots
Port ${SSH_PORT}

# (CIS 5.2.11) Sin autenticación por contraseña
PasswordAuthentication no
KbdInteractiveAuthentication no

# (CIS 5.2.10) Sin login directo de root
PermitRootLogin no

# (CIS 5.2.7) Intentos permitidos
MaxAuthTries 3

# (CIS 5.2.16) Desconexión por inactividad.
# ClientAliveCountMax 0 (como pedía la guía) cierra la sesión a los 300s en
# cuanto deja de fluir texto, aunque el cliente esté vivo: eso mataba la
# sesión durante los tramos silenciosos de 'bench init'. Con 3 sondeos la
# tolerancia sube a 15 min y se mantiene el control de inactividad.
ClientAliveInterval 300
ClientAliveCountMax 3

# (CIS 5.2.6) Sin reenvío de gráficos
X11Forwarding no

# (CIS 5.2.17) Tiempo límite para autenticarse
LoginGraceTime 30

# (CIS 5.2.12) Nunca un usuario sin clave
PermitEmptyPasswords no

# Autenticación por llave pública
PubkeyAuthentication yes
AuthenticationMethods publickey

# Reenvío TCP: la guía original indica 'yes' aunque su comentario dice
# "bloquear". CIS recomienda 'no'. Se deja en 'yes' para no romper túneles
# de administración de la base de datos; cámbialo a 'no' si no los usas.
AllowTcpForwarding yes

# Superficie mínima: solo el usuario operativo entra por SSH
AllowUsers ${NEW_USER}

# (CIS 5.2.20) Advertencia legal
Banner /etc/issue.net
SSHCONF
  chmod 600 "${ETC}/ssh/sshd_config.d/99-custom.conf"

  # El banner de la empresa se pinta también en /etc/issue.net, que es lo
  # que ve cualquiera al conectarse por SSH antes de autenticarse.
  {
    printf '\n'
    banner_empresa_texto "$EMPRESA"
    cat <<'BANNER'

***************************************************************************
                          ACCESO RESTRINGIDO
  Sistema de uso exclusivo para personal autorizado. Toda actividad es
  monitoreada y registrada. El acceso no autorizado será perseguido
  conforme a la legislación vigente.
***************************************************************************
BANNER
  } > "${ETC}/issue.net"
  chmod 644 "${ETC}/issue.net"
  ok "Configuración y banner escritos."

  info "Validando sintaxis (sshd -t)..."
  if ! command -v sshd >/dev/null 2>&1; then
    warn "sshd no está instalado (plantilla LXC mínima); lo instalo ahora."
    apt_do install -y openssh-server </dev/null
  fi
  # Las plantillas LXC mínimas no traen claves de host y 'sshd -t' falla con
  # "no hostkeys available". 'ssh-keygen -A' genera sólo las que falten.
  if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
    warn "Faltan las claves de host de SSH; las genero."
    ssh-keygen -A >/dev/null 2>&1 || warn "ssh-keygen -A falló."
  fi
  # 'sshd' exige su directorio de separación de privilegios. Lo crea
  # ssh.service al arrancar (RuntimeDirectory=sshd), así que en un CT donde
  # el servicio nunca se ha iniciado no existe y 'sshd -t' aborta con
  # "Missing privilege separation directory: /run/sshd".
  if [[ ! -d /run/sshd ]]; then
    mkdir -p /run/sshd && chmod 0755 /run/sshd
    ok "Creado /run/sshd (lo exige sshd para validar la configuración)."
  fi
  # Y que persista tras reiniciar el contenedor, no sólo en esta sesión.
  if [[ ! -f "${ETC}/tmpfiles.d/sshd-run.conf" ]]; then
    mkdir -p "${ETC}/tmpfiles.d"
    echo 'd /run/sshd 0755 root root -' > "${ETC}/tmpfiles.d/sshd-run.conf"
  fi

  # Con límite de tiempo y entrada cerrada: este paso jamás puede quedarse
  # esperando, porque un bloqueo aquí ocurre ANTES de tener acceso alterno.
  SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"
  if timeout 60 "$SSHD_BIN" -t </dev/null; then
    ok "Sintaxis válida."
  else
    SSHD_RC=$?
    if (( SSHD_RC == 124 )); then
      fail "'sshd -t' agotó los 60 s (algo muy anómalo)."
    else
      fail "'sshd -t' falló con código ${SSHD_RC}. Detalle:"
      timeout 30 "$SSHD_BIN" -t </dev/null 2>&1 | sed 's/^/      /' || true
    fi
    fail "Aborto ANTES de reiniciar el servicio para no perder el acceso."
    fail "Revisa: ${ETC}/ssh/sshd_config.d/99-custom.conf"
    fail "Si menciona /run/sshd:  mkdir -p /run/sshd && chmod 0755 /run/sshd"
    exit 1
  fi

  # Firewall local ANTES de mover el puerto: si UFW está activo y no abrimos
  # el puerto nuevo, el reinicio nos deja fuera.
  # [P7] En un CT no privilegiado iptables suele estar vetado: ufw falla y NO
  # debe abortar el despliegue: el firewall se define en el anfitrión.
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ufw allow "${SSH_PORT}/tcp" comment 'SSH bashcore' >/dev/null 2>&1 \
       && ufw allow 80/tcp >/dev/null 2>&1 && ufw allow 443/tcp >/dev/null 2>&1; then
      ok "UFW: abiertos ${SSH_PORT}, 80 y 443."
    else
      warn "UFW activo pero rechazó las reglas (típico en LXC sin capacidades de red)."
      warn "Configura el firewall en el sistema anfitrión."
    fi
  elif (( IS_CT )); then
    info "Sin UFW activo: abre tcp/${SSH_PORT}, tcp/80 y tcp/443 en el anfitrión."
  else
    warn "UFW inactivo. Abre el puerto ${SSH_PORT} en el firewall del proveedor."
  fi

  info "Desactivando ssh.socket (en 24.04 fuerza el puerto 22)..."
  systemctl disable --now ssh.socket 2>/dev/null || info "ssh.socket no estaba activo."
  systemctl enable --now ssh.service
  systemctl restart ssh
  sleep 3

  # [C10] Red de seguridad: si el puerto nuevo no escucha, revertimos al
  # socket de Ubuntu para no quedarnos fuera del servidor.
  if ss -H -tln | grep -q ":${SSH_PORT}[[:space:]]"; then
    ok "SSH escuchando en el puerto ${SSH_PORT}."
    ok "Tu sesión actual sigue viva: las conexiones establecidas no se cortan."
  else
    fail "SSH NO escucha en ${SSH_PORT}. Restaurando el acceso por el puerto 22..."
    systemctl enable --now ssh.socket 2>/dev/null || true
    fail "Revisa: journalctl -u ssh -n 50"
    exit 1
  fi
  mark_done fase1_sshd
fi

avance ssh OK
avance db RUN

# =============================================================================
#  FASE 2: CAPA DE DATOS (MARIADB)  (CIS 2.9, 4.x, 8.1)
# =============================================================================
actividad "instalando y asegurando MariaDB"
phase "FASE 2: CAPA DE DATOS (${MARIADB_VERSION})"

if is_done fase2_install; then
  skip "Instalación de MariaDB"
else
  info "Instalando prerequisitos del repositorio..."
  apt_do install -y curl software-properties-common apt-transport-https ca-certificates

  # --- Repositorio de MariaDB -------------------------------------------
  # El instalador oficial añade TRES repositorios: mariadb-server, maxscale
  # y tools. Frappe sólo necesita el primero, pero si maxscale no publica
  # para esta versión de Ubuntu devuelve 404 y 'apt update' falla ENTERO,
  # abortando el despliegue por un repositorio que no usamos.
  CODENAME="$( . /etc/os-release 2>/dev/null; printf '%s' "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}" )"

  repo_mariadb_ok() {
    # ¿El repositorio responde para esta distribución? Se comprueba de verdad.
    apt_do update >/dev/null 2>&1
  }

  configurar_repo_mariadb() {  # $1 = codename a forzar (vacío = automático)
    local forzado="${1:-}"
    rm -f "${ETC}/apt/sources.list.d/"mariadb* 2>/dev/null || true
    local args=(--mariadb-server-version="${MARIADB_VERSION}" --skip-maxscale --skip-tools)
    if [[ -n "$forzado" ]]; then
      args+=(--os-type=ubuntu --os-version="$forzado")
    fi
    curl -LsS https://r.mariadb.com/downloads/mariadb_repo_setup | bash -s -- "${args[@]}" \
      >/dev/null 2>&1 || return 1
    # Por si alguna versión del instalador ignora --skip-maxscale.
    grep -rl 'maxscale' "${ETC}/apt/sources.list.d/" 2>/dev/null | xargs -r rm -f
    return 0
  }

  actividad "configurando el repositorio de MariaDB"
  info "Configurando el repositorio de MariaDB para '${CODENAME:-desconocido}'..."
  REPO_LISTO=0
  if configurar_repo_mariadb "" && repo_mariadb_ok; then
    ok "Repositorio de MariaDB operativo para ${CODENAME:-esta versión}."
    REPO_LISTO=1
  else
    # Ubuntu recién salido: MariaDB aún no publica para su nombre en clave.
    # Se usa el de la última LTS soportada, compatible a nivel binario.
    warn "MariaDB todavía no publica paquetes para '${CODENAME}'."
    warn "Se usará el repositorio de Ubuntu 24.04 (noble), compatible."
    warn "Cuando MariaDB publique para '${CODENAME}', este script lo usará solo."
    if configurar_repo_mariadb noble && repo_mariadb_ok; then
      ok "Repositorio de MariaDB operativo (compatibilidad noble)."
      REPO_LISTO=1
    fi
  fi
  if (( REPO_LISTO == 0 )); then
    warn "No se pudo configurar el repositorio de MariaDB."
    warn "Se usará la versión incluida en la distribución."
    rm -f "${ETC}/apt/sources.list.d/"mariadb* 2>/dev/null || true
    apt_do update || true
  fi

  info "Instalando servidor, cliente y librerías de desarrollo..."
  apt_do install -y mariadb-server mariadb-client libmariadb-dev
  # libmysqlclient-dev es opcional: en algunos mirrors choca con el repo de
  # MariaDB. libmariadb-dev + pkg-config ya bastan para compilar mysqlclient.
  apt_do install -y libmysqlclient-dev 2>/dev/null \
    || warn "libmysqlclient-dev no disponible; sigo con libmariadb-dev."
  ok "MariaDB: $(mariadb --version 2>/dev/null || echo '?')"
  mark_done fase2_install
fi

if is_done fase2_config; then
  skip "Configuración de MariaDB"
else
  info "Escribiendo ${ETC}/mysql/mariadb.conf.d/frappe.cnf ..."
  mkdir -p "${ETC}/mysql/mariadb.conf.d"
  cat > "${ETC}/mysql/mariadb.conf.d/frappe.cnf" <<'DBCONF'
[mysqld]
# --- Requisitos de Frappe --------------------------------------------------
character-set-client-handshake  = FALSE
character-set-server            = utf8mb4
collation-server                = utf8mb4_unicode_ci

# Parámetros legados de InnoDB: Barracuda ya es el formato por defecto y
# estas variables fueron ELIMINADAS en MariaDB 10.3+. Sin el prefijo
# 'loose-' el servidor se niega a arrancar por "unknown variable".
loose-innodb-file-format        = barracuda
loose-innodb-file-per-table     = 1
loose-innodb-large-prefix       = 1

# --- CIS Hardening ---------------------------------------------------------
bind-address        = 127.0.0.1   # (CIS 2.9) solo conexiones locales
local-infile        = 0           # (CIS 8.1) sin carga de archivos locales
skip-symbolic-links = 1           # sin enlaces simbólicos

# NO habilitar skip-name-resolve. Si se activa, MariaDB deja de traducir
# 127.0.0.1 -> 'localhost' y entonces:
#   - 'root'@'localhost' sólo funciona por socket Unix; toda conexión TCP
#     (-h 127.0.0.1) es rechazada con "Access denied".
#   - El usuario que crea 'bench new-site' (usuario@'localhost') deja de
#     funcionar, porque Frappe se conecta por TCP: el sitio se queda sin
#     acceso a su propia base de datos.
# Fue la causa del fallo de la Fase 2 en la v2/v3.

[mysql]
default-character-set = utf8mb4
DBCONF
  chmod 644 "${ETC}/mysql/mariadb.conf.d/frappe.cnf"

  # --- [P6] Ajustes obligatorios en contenedores ---------------------------
  # Dos motivos por los que MariaDB no arranca dentro de un contenedor:
  #  a) io_setup() / AIO nativo: el CT no siempre tiene acceso a io_uring o
  #     agota aio-max-nr del host => "Can't initialize AIO subsystem".
  #  b) LimitNOFILE=infinity en la unidad systemd: dentro de LXC se traduce
  #     en un valor absurdo y mysqld aborta o consume RAM al arrancar.
  write_lxc_tuning() {
    cat > "${ETC}/mysql/mariadb.conf.d/zz-lxc.cnf" <<'LXCCNF'
[mysqld]
# ==========================================================
#  Ajustes para contenedores (Proxmox CT / LXC)
#  Generado por bashcore-frappe16
# ==========================================================
# El AIO nativo no es fiable dentro de un CT: sin esto mysqld puede no
# arrancar con "Can't initialize AIO subsystem" / io_setup EAGAIN.
innodb_use_native_aio = 0

# performance_schema consume ~400MB de RAM: en un CT es un lujo innecesario.
performance_schema = OFF

# Menos hilos de limpieza: los CT suelen tener pocos cores asignados.
innodb_read_io_threads  = 2
innodb_write_io_threads = 2
LXCCNF
    chmod 644 "${ETC}/mysql/mariadb.conf.d/zz-lxc.cnf"

    # Acotamos LimitNOFILE mediante override de systemd (no editamos la unidad).
    mkdir -p "${ETC}/systemd/system/mariadb.service.d"
    cat > "${ETC}/systemd/system/mariadb.service.d/override.conf" <<'LXCOVR'
[Service]
# 'infinity' rompe en LXC: fijamos un valor alto pero finito.
LimitNOFILE=1048576
LimitMEMLOCK=524288
LXCOVR
    systemctl daemon-reload 2>/dev/null || true
  }

  if (( IS_CT )); then
    info "Aplicando ajustes de MariaDB para contenedor (AIO, NOFILE)..."
    write_lxc_tuning
    ok "zz-lxc.cnf y override de systemd escritos."
  fi

  # --- [ARM] Memoria de InnoDB acorde a la placa -------------------------
  # MariaDB arranca con 128 MB de buffer pool. En una placa dedicada sobra
  # RAM: el 25 % (2 GB con 8 GB) mantiene las tablas de Frappe en memoria y
  # ahorra lecturas a la tarjeta. Archivo propio, como zz-lxc.cnf.
  if [[ "$ARCH" == "arm64" ]]; then
    ARM_POOL_MB=$(( (MEM_MB + 512) / 1024 * 1024 / 4 ))
    (( ARM_POOL_MB < 256 )) && ARM_POOL_MB=256
    cat > "${ETC}/mysql/mariadb.conf.d/zz-arm64.cnf" <<ARMCNF
[mysqld]
# Generado por bashcore-frappe en arm64: 25 % de ${MEM_MB} MB de RAM.
innodb_buffer_pool_size = ${ARM_POOL_MB}M
ARMCNF
    chmod 644 "${ETC}/mysql/mariadb.conf.d/zz-arm64.cnf"
    ok "zz-arm64.cnf: innodb_buffer_pool_size = ${ARM_POOL_MB}M."
  fi

  info "Habilitando y reiniciando el servicio..."
  systemctl enable --now mariadb 2>/dev/null || true

  # Arranque con espera activa; devuelve 0 solo si el socket responde.
  start_mariadb() {
    systemctl restart mariadb 2>/dev/null || true
    local _i
    for _i in $(seq 30); do
      if mariadb-admin ping >/dev/null 2>&1; then return 0; fi
      sleep 2
    done
    systemctl is-active --quiet mariadb && return 0
    return 1
  }

  if start_mariadb; then
    ok "MariaDB activo y respondiendo."
  else
    # Segundo intento: el fallo casi siempre es AIO, incluso en VMs con
    # aio-max-nr agotado. Aplicamos el tuning y reintentamos una vez.
    warn "MariaDB no respondió. Aplico los ajustes de contenedor y reintento..."
    write_lxc_tuning
    if start_mariadb; then
      ok "MariaDB activo tras desactivar el AIO nativo."
    else
      fail "MariaDB no arrancó. Diagnóstico:"
      journalctl -u mariadb -n 30 --no-pager 2>/dev/null | sed 's/^/      /' || true
      tail -n 20 /var/log/mysql/error.log 2>/dev/null | sed 's/^/      /' || true
      fail "En un CT revisa también: dmesg del NODO y aio-max-nr del host."
      exit 1
    fi
  fi
  mark_done fase2_config
fi

# --- 2.3 Hardening SQL no interactivo (reemplaza mysql_secure_installation) --
# [F3] MariaDB puede estar en tres estados distintos según si el script ya
# corrió antes. Los sondeamos todos en lugar de asumir uno: así el script es
# reanudable desde cualquier punto sin quedarse fuera de su propia base.
DB_MODE=""

db_try() {   # $1 = modo de conexión; 0 si conecta
  case "$1" in
    socket-pass)   mariadb -u root -p"${DB_ROOT_PASS}" -e "SELECT 1" ;;
    tcp-pass)      mariadb -u root -p"${DB_ROOT_PASS}" -h 127.0.0.1 -e "SELECT 1" ;;
    socket-nopass) mariadb -u root -e "SELECT 1" ;;
    *) return 1 ;;
  esac >/dev/null 2>&1
}

db_probe() {
  local m
  for m in socket-pass tcp-pass socket-nopass; do
    if db_try "$m"; then DB_MODE="$m"; return 0; fi
  done
  DB_MODE=""
  return 1
}

db_exec_file() {  # ejecuta un .sql con el modo ya detectado
  case "$DB_MODE" in
    socket-pass)   mariadb -u root -p"${DB_ROOT_PASS}" < "$1" ;;
    tcp-pass)      mariadb -u root -p"${DB_ROOT_PASS}" -h 127.0.0.1 < "$1" ;;
    socket-nopass) mariadb -u root < "$1" ;;
    *) return 1 ;;
  esac
}

if is_done fase2_secure && db_try socket-pass && db_try tcp-pass; then
  skip "Hardening SQL (socket y TCP ya autentican con contraseña)"
else
  if ! db_probe; then
    fail "No puedo autenticarme en MariaDB de ninguna forma:"
    fail "  - socket + contraseña   : NO"
    fail "  - TCP 127.0.0.1 + clave : NO"
    fail "  - socket sin contraseña : NO"
    fail "Si root ya tiene OTRA contraseña, relanza el script con ESA."
    fail "Rescate: systemctl stop mariadb && mariadbd-safe --skip-grant-tables"
    exit 1
  fi
  case "$DB_MODE" in
    socket-nopass) info "Conexión por unix_socket sin contraseña (instalación limpia)." ;;
    socket-pass)   info "Conexión por socket con contraseña (root ya migrado)." ;;
    tcp-pass)      info "Conexión por TCP con contraseña." ;;
  esac

  info "Aplicando hardening SQL (equivalente a mysql_secure_installation)..."
  SQL_TMP="$(mktemp)"; chmod 600 "$SQL_TMP"
  # [v16.0.6] La contraseña entra como literal SQL ya escapado. Y se fija el
  # sql_mode de la sesión: con NO_BACKSLASH_ESCAPES activo, el escape \' no
  # significaría nada y la sentencia se partiría igual que antes.
  DB_ROOT_PASS_SQL="$(sql_quote "$DB_ROOT_PASS")"
  cat > "$SQL_TMP" <<SQLEOF
SET SESSION sql_mode = REPLACE(@@SESSION.sql_mode, 'NO_BACKSLASH_ESCAPES', '');
USE mysql;
-- (CIS 4.x) Sin usuarios anónimos
DELETE FROM global_priv WHERE User='';
-- (CIS 4.x) root sólo desde local (localhost / 127.0.0.1 / ::1)
DELETE FROM global_priv WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1');
-- (CIS 4.x) Fuera la base de datos de prueba
DROP DATABASE IF EXISTS test;
DELETE FROM db WHERE Db='test' OR Db='test\\_%';
-- PASO CRÍTICO: unix_socket -> mysql_native_password.
-- Frappe corre como '${NEW_USER}', no como root del SO. Sin esto MariaDB
-- rechaza la conexión aunque la contraseña sea correcta.
ALTER USER 'root'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD(${DB_ROOT_PASS_SQL});

-- [F2] Frappe/bench se conectan por TCP a 127.0.0.1: declaramos las cuentas
-- literales para que la autenticación funcione con o sin resolución de nombres.
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING PASSWORD(${DB_ROOT_PASS_SQL});
ALTER USER 'root'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING PASSWORD(${DB_ROOT_PASS_SQL});
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;

CREATE USER IF NOT EXISTS 'root'@'::1' IDENTIFIED VIA mysql_native_password USING PASSWORD(${DB_ROOT_PASS_SQL});
ALTER USER 'root'@'::1' IDENTIFIED VIA mysql_native_password USING PASSWORD(${DB_ROOT_PASS_SQL});
GRANT ALL PRIVILEGES ON *.* TO 'root'@'::1' WITH GRANT OPTION;

FLUSH PRIVILEGES;
SQLEOF

  db_exec_file "$SQL_TMP"
  shred -u "$SQL_TMP" 2>/dev/null || rm -f "$SQL_TMP"
  ok "Hardening SQL aplicado."

  # QA en los DOS caminos: socket (administración) y TCP (lo que usa Frappe).
  info "Validando el acceso por socket con contraseña..."
  if db_try socket-pass; then
    ok "Socket + contraseña: correcto."
  else
    fail "El acceso por socket con contraseña falló tras el ALTER USER."
    exit 1
  fi

  info "Validando el acceso TCP 127.0.0.1 (el que usará Frappe)..."
  if db_try tcp-pass; then
    ok "TCP 127.0.0.1 + contraseña: correcto."
    mark_done fase2_secure
  else
    fail "El acceso TCP falló. Diagnóstico automático:"
    if grep -rn 'skip-name-resolve' "${ETC}/mysql/" 2>/dev/null | grep -vE ':\s*#'; then
      fail "  ^^ Hay 'skip-name-resolve' activo: eso rompe usuario@'localhost'"
      fail "     por TCP. Comenta esa línea y reinicia MariaDB."
    fi
    fail "  Cuentas de root registradas:"
    mariadb -u root -p"${DB_ROOT_PASS}" -e \
      "SELECT User,Host FROM mysql.global_priv WHERE User='root';" 2>/dev/null \
      | sed 's/^/      /' || true
    fail "  Comprueba también bind-address (debe ser 127.0.0.1) y el firewall local."
    exit 1
  fi
fi

avance db OK
avance runtime RUN

# =============================================================================
#  FASE 3: ENTORNO DE EJECUCIÓN (dependencias globales)
# =============================================================================
actividad "instalando dependencias del entorno"
phase "FASE 3: ENTORNO DE EJECUCIÓN"

if is_done fase3_deps; then
  skip "Dependencias de sistema"
else
  info "Instalando compiladores C/C++, Redis, fuentes, Nginx y Supervisor..."
  apt_do install -y \
    git pkg-config libmariadb-dev python3-dev python3-setuptools build-essential \
    redis-server xvfb libfontconfig fontconfig xfonts-75dpi xfonts-base \
    curl wget pipx supervisor nginx cron ca-certificates
  ok "Dependencias apt instaladas."
  # [v16] NO se modifica supervisord.conf. En la v11/v13 se le añadía
  # 'chown/chmod' para que el usuario pudiera usar supervisorctl sin sudo,
  # pero Ubuntu YA trae 'chmod=0700': el duplicado provoca
  # DuplicateOptionError en configparser y 'bench setup production' aborta.
  # El sudoers NOPASSWD (más abajo) resuelve lo mismo sin tocar el archivo.
  info "supervisord.conf se deja intacto (el sudoers evita el prompt de sudo)."

  systemctl enable --now redis-server 2>/dev/null || warn "redis-server no se pudo habilitar."
  if systemctl is-active --quiet redis-server; then
    ok "Redis activo."
  else
    warn "Redis del sistema inactivo. Frappe usa sus PROPIAS instancias de Redis"
    warn "(puertos 11000/12000/13000) lanzadas por bench/supervisor, así que no"
    warn "es bloqueante, pero conviene revisarlo: journalctl -u redis-server"
  fi
  if (( IS_CT )); then
    # sysctl no es escribible desde un CT no privilegiado.
    info "Nota: el aviso de overcommit de Redis se corrige en el anfitrión."
  fi
  mark_done fase3_deps
fi

# --- wkhtmltopdf con Qt parcheado (el de los repos de Ubuntu NO sirve) ------
# [C8] El .deb de jammy sobre noble puede quedar a medias: 'apt install -f'
# es capaz de REMOVER el paquete para resolver dependencias. Verificamos que
# el binario funcione de verdad y, si no, degradamos a advertencia en lugar
# de matar el despliegue (solo se pierde la impresión de PDF).
if is_done fase3_wkhtmltopdf; then
  skip "wkhtmltopdf"
else
  WK_VER=""
  if command -v wkhtmltopdf >/dev/null 2>&1 && WK_VER="$(wkhtmltopdf --version 2>/dev/null)"; then
    :
  else
    info "Instalando wkhtmltopdf ${WKHTML_VERSION} (Qt parcheado)..."
    WK_DEB="wkhtmltox_${WKHTML_VERSION}.jammy_${ARCH}.deb"
    WK_URL="https://github.com/wkhtmltopdf/packaging/releases/download/${WKHTML_VERSION}/${WK_DEB}"
    if ( cd /tmp && wget -q "$WK_URL" ); then
      dpkg -i "/tmp/${WK_DEB}" 2>/dev/null || true   # puede fallar por deps...
      apt_do install -f -y || true                   # ...y aquí se resuelven
      rm -f "/tmp/${WK_DEB}"
      WK_VER="$(wkhtmltopdf --version 2>/dev/null || true)"
    else
      warn "No se pudo descargar wkhtmltopdf desde GitHub."
    fi
  fi
  if [[ -n "$WK_VER" ]]; then
    ok "wkhtmltopdf: ${WK_VER}"
    grep -qi "with patched qt" <<<"$WK_VER" \
      || warn "Sin 'patched qt': los PDF saldrán sin encabezados/pies."
    mark_done fase3_wkhtmltopdf
  else
    warn "wkhtmltopdf NO quedó operativo. La impresión de PDF fallará."
    warn "El resto de la instalación continúa; se puede arreglar después."
  fi
fi

# --- [ARM] Segundo intento de wkhtmltopdf en arm64 --------------------------
# Ubuntu 26.04 ya no trae el paquete wkhtmltopdf: no hay alternativa en apt.
# Si el build de arriba no quedó operativo, se prueba 0.12.6.1-3, el otro
# publicado para jammy_arm64 (mismas dependencias, resueltas en 26.04).
if [[ "$ARCH" == "arm64" ]] && ! is_done fase3_wkhtmltopdf; then
  WK_DEB="wkhtmltox_0.12.6.1-3.jammy_arm64.deb"
  WK_URL="https://github.com/wkhtmltopdf/packaging/releases/download/0.12.6.1-3/${WK_DEB}"
  info "Reintentando wkhtmltopdf con ${WK_DEB}..."
  if ( cd /tmp && wget -q "$WK_URL" ); then
    dpkg -i "/tmp/${WK_DEB}" 2>/dev/null || true
    apt_do install -f -y || true
    rm -f "/tmp/${WK_DEB}"
  fi
  WK_VER="$(wkhtmltopdf --version 2>/dev/null || true)"
  if [[ -n "$WK_VER" ]]; then
    ok "wkhtmltopdf: ${WK_VER}"
    mark_done fase3_wkhtmltopdf
  else
    warn "wkhtmltopdf sigue sin funcionar en arm64: los PDF no se generarán."
  fi
fi

# =============================================================================
#  CAMBIO DE CONTEXTO: Fases 3.2, 4, 5 y 6 corren como el usuario operativo
#  Estrategia: sub-script + archivo .env (0600) y 'su - usuario'. Un único
#  punto de expansión de variables => cero riesgo de quoting.
# =============================================================================
avance runtime OK
phase "CAMBIO DE CONTEXTO: root -> ${NEW_USER}"

# [S2] Red de seguridad: durante la instalación, el usuario operativo no
# puede quedarse esperando una contraseña. Al terminar se sustituye por un
# permiso mínimo (sólo lo que Frappe necesita para gestionar sus servicios).
SUDOERS_INSTALL="${ETC}/sudoers.d/99-bashcore-install"
mkdir -p "${ETC}/sudoers.d"

# Ubuntu 25.10+ trae 'sudo-rs', una reimplementación con gramática reducida
# que rechaza directivas como 'Defaults:usuario !requiretty'. Se prueban tres
# formas, de la más completa a la más simple, y se conserva la primera que el
# propio visudo acepte.
sudoers_valido() {
  command -v visudo >/dev/null 2>&1 || return 0   # sin visudo no hay validación
  visudo -cf "$1" >/dev/null 2>&1
}

SUDOERS_OK=0
for _intento in 1 2 3; do
  case "$_intento" in
    1) printf '# Temporal: creado por bashcore durante la instalación.\n%s ALL=(ALL) NOPASSWD: ALL\nDefaults:%s !requiretty\n' "$NEW_USER" "$NEW_USER" > "$SUDOERS_INSTALL" ;;
    2) printf '# Temporal: creado por bashcore durante la instalación.\n%s ALL=(ALL) NOPASSWD: ALL\n' "$NEW_USER" > "$SUDOERS_INSTALL" ;;
    3) printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$NEW_USER" > "$SUDOERS_INSTALL" ;;
  esac
  chmod 440 "$SUDOERS_INSTALL"
  if sudoers_valido "$SUDOERS_INSTALL"; then SUDOERS_OK=1; break; fi
done

if (( SUDOERS_OK == 1 )); then
  ok "Permisos temporales de sudo concedidos a '${NEW_USER}' (sin contraseña)."
else
  # Antes esto ABORTABA el despliegue. Es una red de seguridad, no un
  # requisito: el socket de Supervisor ya evita que bench necesite sudo y,
  # al no haber terminal, cualquier sudo suelto falla al instante en vez de
  # bloquear. Se avisa y se continúa.
  rm -f "$SUDOERS_INSTALL"
  warn "Este sistema no aceptó el archivo sudoers (probablemente sudo-rs)."
  warn "Se continúa sin él: si algún paso necesitara sudo, fallará con un"
  warn "mensaje claro en lugar de quedarse esperando una contraseña."
fi


ENV_FILE="${USER_HOME}/.bashcore.env"
USER_SCRIPT="${USER_HOME}/bashcore-user-phase.sh"

umask 077
# [v16.0.6] Cada valor pasa por sh_quote. Antes se escribía VAR='${VAR}' a
# pelo: una comilla simple en la contraseña partía la asignación y el
# 'source' de la fase de usuario ejecutaba el resto de la línea como código.
# Ése era el motivo real de prohibir comillas, no un capricho.
cat > "$ENV_FILE" <<ENVEOF
NEW_USER=$(sh_quote "${NEW_USER}")
DB_ROOT_PASS=$(sh_quote "${DB_ROOT_PASS}")
ADMIN_PASS=$(sh_quote "${ADMIN_PASS}")
SITE_NAME=$(sh_quote "${SITE_NAME}")
NVM_VERSION=$(sh_quote "${NVM_VERSION}")
NODE_VERSION=$(sh_quote "${NODE_VERSION}")
PYTHON_VERSION=$(sh_quote "${PYTHON_VERSION}")
FRAPPE_BRANCH=$(sh_quote "${FRAPPE_BRANCH}")
APPS_SEL=$(sh_quote "${APPS_SEL}")
WIKI_BRANCH=$(sh_quote "${WIKI_BRANCH}")
APPS_DISPONIBLES=$(sh_quote "${APPS_DISPONIBLES}")
IS_CT=$(sh_quote "${IS_CT}")
NODE_OPTS=$(sh_quote "${NODE_OPTS}")
LANG=$(sh_quote "${LANG}")
PROGRESS_FILE=$(sh_quote "${PROGRESS_FILE}")
ENVEOF
chown "${NEW_USER}:${NEW_USER}" "$ENV_FILE"
chmod 600 "$ENV_FILE"
# El archivo de progreso es compartido: root lo crea, el usuario lo amplía.
touch "$PROGRESS_FILE" 2>/dev/null || true
chown "${NEW_USER}:${NEW_USER}" "$PROGRESS_FILE" 2>/dev/null || true
chmod 664 "$PROGRESS_FILE" 2>/dev/null || true
umask 022
ok "Variables transferidas (0600, solo ${NEW_USER})."

# Heredoc CITADO: nada se expande aquí. Las variables llegan por el .env.
cat > "$USER_SCRIPT" <<'USERPHASE'
#!/usr/bin/env bash
# -----------------------------------------------------------------------------
#  bashcore v2.0 :: Fase de usuario (Fases 3.2, 4, 5 y 6)
#  Invocado como: su - <usuario> -c 'bash este_script'
# -----------------------------------------------------------------------------
set -Eeuo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'
BLUE='\033[0;36m';  BOLD='\033[1m';   NC='\033[0m'
phase() { echo -e "\n${BLUE}${BOLD}--------------------------------------------------------------${NC}"
          echo -e "${BLUE}${BOLD} $* ${NC}"
          echo -e "${BLUE}${BOLD}--------------------------------------------------------------${NC}"; }
ok()    { echo -e "  ${GREEN}[ OK ]${NC} $*"; }
info()  { echo -e "  ${BLUE}[INFO]${NC} $*"; }
# warn y fail salen al log Y a la pantalla: un problema nunca queda oculto.
warn()  { echo -e "  ${YELLOW}[WARN]${NC} $*"; }
fail()  { echo -e "  ${RED}[FAIL]${NC} $*"; }
skip()  { echo -e "  ${YELLOW}[SKIP]${NC} $* ${YELLOW}(ya completado)${NC}"; }

# El trap se guarda en una variable porque hay bloques (NVM, apagado de
# servicios) donde hay que quitarlo y volver a ponerlo.
# HALLAZGO VERIFICADO: 'set +e' NO desactiva el trap ERR. Aislar un bloque
# frágil exige 'trap - ERR' además de 'set +e'.
# shellcheck disable=SC2154
ERR_TRAP='rc=$?; fail "Fase de usuario abortada (código $rc) en línea $LINENO: ${BASH_COMMAND}"; exit $rc'
# shellcheck disable=SC2064  # ERR_TRAP se asignó con comillas simples: $?/$LINENO no se expanden aquí
trap "$ERR_TRAP" ERR

# shellcheck disable=SC1091
source "$HOME/.bashcore.env"

BENCH_DIR="$HOME/frappe-bench"
USTATE="$HOME/.bashcore-state"
mkdir -p "$USTATE"
is_done()   { [[ -f "${USTATE}/$1.done" ]]; }
mark_done() { date -Is > "${USTATE}/$1.done"; }

export PATH="$HOME/.local/bin:$PATH"
# [S8] Sin esto, Python bufferiza la salida en bloques de 8KB y el log parece
# congelado durante minutos aunque el proceso esté trabajando.
export PYTHONUNBUFFERED=1
export PIP_DISABLE_PIP_VERSION_CHECK=1

# [S4] Todo paso largo va con límite de tiempo: si algo se cuelga de verdad
# (red muerta, lock de git, prompt oculto esperando entrada), falla con un
# mensaje claro en lugar de dejar el despliegue esperando horas.
run_step() {
  local secs="$1" desc="$2"; shift 2
  local rc=0
  info "→ ${desc}  (límite ${secs}s)"
  local t0; t0="$(date +%s)"
  if command -v timeout >/dev/null 2>&1; then
    timeout --signal=TERM --kill-after=30 "$secs" "$@" || rc=$?
  else
    "$@" || rc=$?
  fi
  local mins=$(( ($(date +%s) - t0) / 60 ))
  if (( rc == 0 )); then
    ok "${desc}: completado en ${mins} min."
    return 0
  elif (( rc == 124 || rc == 137 )); then
    fail "${desc}: TIEMPO AGOTADO tras ${secs}s (${mins} min)."
    fail "  Revisa la red y el espacio en disco; relanza para reintentar."
    return 124
  else
    fail "${desc}: terminó con código ${rc} tras ${mins} min."
    return "$rc"
  fi
}

# Locale UTF-8: bench falla al leer archivos con acentos bajo LANG=POSIX.
export LANG="${LANG:-C.UTF-8}"
# Techo de heap de Node en equipos/CT con poca RAM (evita el OOM del build).
if [[ -n "${NODE_OPTS:-}" ]]; then
  export NODE_OPTIONS="${NODE_OPTS}"
fi
FAILED_APPS=()

# [P4] Cada paso publica su estado en un archivo que el proceso supervisor
# lee para dibujar la barra de progreso. Los identificadores deben coincidir
# con la lista PASOS del script principal (el arnés lo verifica).
# La ruta llega por el archivo de entorno: es el MISMO archivo que usa root,
# para que la barra refleje el despliegue completo y no sólo esta fase.
PROGRESS_FILE="${PROGRESS_FILE:-$HOME/.bashcore-progress}"
touch "$PROGRESS_FILE" 2>/dev/null || true
paso() {  # paso <id> <estado: RUN|OK|ERR>
  printf '%s|%s|%s\n' "$1" "$2" "$(date +%s)" >> "$PROGRESS_FILE"
}

# =============================================================
#  FASE 3.2: NODE.JS + YARN (via NVM)
# =============================================================
paso node RUN
phase "FASE 3.2: NODE ${NODE_VERSION} + YARN"

export NVM_DIR="$HOME/.nvm"
if [[ ! -s "$NVM_DIR/nvm.sh" ]]; then
  info "Instalando NVM ${NVM_VERSION}..."
  curl -o- "https://raw.githubusercontent.com/nvm-sh/nvm/${NVM_VERSION}/install.sh" | bash
else
  info "NVM ya presente."
fi

# Verificamos ANTES de sourcear: si el instalador no dejó el archivo, el
# error debe ser legible y no un fallo críptico dentro de nvm.sh.
if [[ ! -s "$NVM_DIR/nvm.sh" ]]; then
  fail "NVM no quedó instalado: falta ${NVM_DIR}/nvm.sh"
  fail "Causa típica: el firewall bloquea raw.githubusercontent.com."
  fail "Prueba: curl -I https://raw.githubusercontent.com"
  exit 1
fi

# nvm.sh no tolera 'set -u' ni 'set -e'. Y OJO: 'set +e' no basta, porque el
# trap ERR sigue disparando; hay que retirarlo y restaurarlo explícitamente.
set +eu
trap - ERR
# shellcheck disable=SC1091
. "$NVM_DIR/nvm.sh"
nvm install "${NODE_VERSION}"
nvm use "${NODE_VERSION}"
nvm alias default "${NODE_VERSION}"
NVM_RC=$?
set -eu
# shellcheck disable=SC2064  # ERR_TRAP se asignó con comillas simples: $?/$LINENO no se expanden aquí
trap "$ERR_TRAP" ERR
if ! command -v node >/dev/null 2>&1; then
  fail "Node ${NODE_VERSION} no quedó disponible (nvm devolvió ${NVM_RC})."
  fail "Diagnóstico: nvm ls  |  nvm install ${NODE_VERSION} --verbose"
  exit 1
fi

NODE_BIN="$(command -v node)"
ok "Node: $(node -v 2>/dev/null || echo '?') (${NODE_BIN})"
ok "npm : $(npm -v 2>/dev/null || echo '?')"

if ! command -v yarn >/dev/null 2>&1; then
  info "Instalando Yarn (npm genera árboles de dependencias inconsistentes)..."
  npm install -g yarn --silent
fi
ok "Yarn: $(yarn -v 2>/dev/null || echo '?')"
paso node OK

# Publicamos las rutas para que root cree los symlinks globales en la Fase 7.
printf '%s\n' "$NODE_BIN" > "$HOME/.bashcore_node_path"
printf '%s\n' "$(dirname "$NODE_BIN")" > "$HOME/.bashcore_node_dir"

# Persistencia del entorno para logins futuros.
if ! grep -q 'BASHCORE-ENV' "$HOME/.bashrc" 2>/dev/null; then
  cat >> "$HOME/.bashrc" <<'PROFILEEOF'

# --- BASHCORE-ENV (Frappe 16) ---
export PATH="$HOME/.local/bin:$PATH"
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"
[ -s "$NVM_DIR/bash_completion" ] && \. "$NVM_DIR/bash_completion"
# --- /BASHCORE-ENV ---
PROFILEEOF
  ok "Entorno persistido en ~/.bashrc"
fi

# =============================================================
#  FASE 4: EL CORE (pipx, bench, uv, Python)
# =============================================================
paso bench RUN
phase "FASE 4: CORE - frappe-bench, uv y Python ${PYTHON_VERSION}"

info "Configurando pipx en el PATH (cumplimiento PEP 668)..."
pipx ensurepath >/dev/null 2>&1 || true
export PATH="$HOME/.local/bin:$PATH"
hash -r

if command -v bench >/dev/null 2>&1; then
  info "frappe-bench ya instalado: $(bench --version 2>/dev/null || echo '?')"
else
  info "Instalando frappe-bench en entorno aislado..."
  pipx install frappe-bench
  hash -r
  ok "bench: $(bench --version 2>/dev/null || echo 'instalado')"
fi

paso bench OK
paso uv RUN
if ! command -v uv >/dev/null 2>&1; then
  info "Instalando uv (motor de entornos de alto rendimiento)..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
  hash -r
fi
ok "uv: $(uv --version 2>/dev/null || echo '?')"

info "Aprovisionando Python ${PYTHON_VERSION} (requisito de la v16)..."
uv python install "${PYTHON_VERSION}"

# Los intérpretes de uv NO quedan en el PATH: hay que resolver la ruta real
# y exponerla, o 'bench init --python' no la encuentra.
# OJO: aquí vivía el segundo SIGPIPE de la v1 ('find ... | head -n1' mataba
# el script con código 141). Ahora el pipeline está protegido.
PY_BIN="$(uv python find "${PYTHON_VERSION}" 2>/dev/null || true)"
if [[ -z "$PY_BIN" || ! -x "$PY_BIN" ]]; then
  PY_BIN="$( { find "$HOME/.local/share/uv/python" -maxdepth 3 -type f \
               -name "python${PYTHON_VERSION}" 2>/dev/null || true; } | { head -n1 || true; } )"
fi
if [[ -z "$PY_BIN" || ! -x "$PY_BIN" ]]; then
  fail "No localicé el binario de Python ${PYTHON_VERSION} provisto por uv."
  fail "Diagnóstico: uv python list"
  exit 1
fi
mkdir -p "$HOME/.local/bin"
ln -sf "$PY_BIN" "$HOME/.local/bin/python${PYTHON_VERSION}"
ok "Python: $("$PY_BIN" --version 2>&1 || echo '?') -> ${PY_BIN}"

paso uv OK

# --- 4.2 bench init ---------------------------------------------------------
# Verificación de prerequisitos ANTES de empezar: 'bench init' falla a los
# 10 minutos si falta node o yarn, y el diagnóstico queda enterrado.
# Entre intentos hay que apartar el directorio a medias: bench se niega a
# inicializar sobre un directorio que no esté vacío, así que sin esto el
# segundo intento fallaría siempre por un motivo distinto al original.
apartar_bench_roto() {
  if [[ -d "$BENCH_DIR" ]]; then
    local destino
    destino="${BENCH_DIR}.fallido-$(date +%Y%m%d-%H%M%S)"
    mv "$BENCH_DIR" "$destino" 2>/dev/null || rm -rf "$BENCH_DIR"
    info "Restos del intento anterior apartados en ${destino}"
  fi
}

verify_prereqs() {
  local missing=0 c
  for c in git node yarn bench uv; do
    if command -v "$c" >/dev/null 2>&1; then
      ok "  ${c}: $(command -v "$c")"
    else
      fail "  ${c}: NO ENCONTRADO"; missing=1
    fi
  done
  if [[ -x "$HOME/.local/bin/python${PYTHON_VERSION}" ]]; then
    ok "  python${PYTHON_VERSION}: $("$HOME/.local/bin/python${PYTHON_VERSION}" --version 2>&1 || echo '?')"
  else
    fail "  python${PYTHON_VERSION}: NO ENCONTRADO"; missing=1
  fi
  return "$missing"
}

if [[ -d "$BENCH_DIR/apps/frappe" ]]; then
  skip "bench init"
else
  paso init RUN
  phase "FASE 4.2: bench init (${FRAPPE_BRANCH})"

  # [V5] Recursos: 'yarn install' de frappe copia decenas de miles de archivos
  # y es donde muere una instalación con poca memoria o poco disco.
  RAM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
  SWP_MB=$(awk '/SwapTotal/{print int($2/1024)}' /proc/meminfo)
  DISK_GB=$(df -BG --output=avail "$HOME" 2>/dev/null | tail -1 | tr -dc '0-9')
  info "Recursos: RAM ${RAM_MB}MB + swap ${SWP_MB}MB, disco libre ${DISK_GB:-?}GB"
  if (( RAM_MB + SWP_MB < 3000 )); then
    warn "Menos de 3GB entre RAM y swap: 'yarn install' puede CONGELARSE."
    warn "Amplía memoria y swap del contenedor desde el sistema anfitrión."
  fi
  if [[ -n "${DISK_GB:-}" ]] && (( DISK_GB < 8 )); then
    fail "Sólo ${DISK_GB}GB libres: frappe + node_modules necesitan ~8GB."
    exit 1
  fi

  info "Verificando prerequisitos..."
  if ! verify_prereqs; then
    fail "Faltan prerequisitos: 'bench init' fallaría a mitad de camino."
    exit 1
  fi

  # [S5] Un 'bench init' interrumpido deja el directorio a medias, y bench se
  # niega a inicializar sobre un directorio no vacío: el reintento quedaría
  # bloqueado para siempre. Lo apartamos con fecha.
  if [[ -d "$BENCH_DIR" ]]; then
    BROKEN="${BENCH_DIR}.roto-$(date +%Y%m%d-%H%M%S)"
    warn "Existe ${BENCH_DIR} pero SIN apps/frappe: intento anterior interrumpido."
    mv "$BENCH_DIR" "$BROKEN"
    warn "Apartado en ${BROKEN} (bórralo cuando confirmes que todo va bien)."
  fi

  cd "$HOME"
  # [S6] --skip-assets si bench lo soporta: los assets se compilan UNA sola
  # vez al final (Fase 6), no aquí y otra vez después. Ahorra RAM y tiempo,
  # y es lo que evita el OOM en contenedores con poca memoria.
  # SIN --verbose: con él, yarn emite una línea por archivo copiado (~60.000)
  # y el log, la tubería y el espejo se vuelven el cuello de botella real.
  INIT_ARGS=(--frappe-branch "${FRAPPE_BRANCH}" frappe-bench
             --python "$HOME/.local/bin/python${PYTHON_VERSION}")
  if bench init --help 2>&1 | grep -q -- '--skip-assets'; then
    INIT_ARGS+=(--skip-assets)
    info "Se usará --skip-assets (los assets se compilan al final)."
  fi

  # NOTA: no existe ningún flag '--uv' en bench 5.31 (verificado en el código
  # fuente); uv se usa POR DEFECTO y se desactiva con BENCH_DISABLE_UV=1.
  # Añadir '--uv' haría fallar el comando al instante por opción desconocida.
  INIT_OK=0
  if run_step 3600 "bench init ${FRAPPE_BRANCH}" bench init "${INIT_ARGS[@]}"; then
    INIT_OK=1
  else
    # [A3] Segundo intento con el gestor clásico: si el fallo viene de uv
    # (resolución de dependencias, red, versión de Python), pip suele pasar.
    # [Z5] Intento 2: gestor clásico. Si el problema estaba en la resolución
    # de dependencias de uv, pip lo resuelve por otro camino.
    warn "Intento 1 fallido. Intento 2: BENCH_DISABLE_UV=1 (pip clásico)..."
    apartar_bench_roto
    if BENCH_DISABLE_UV=1 run_step 3600 "bench init (sin uv)" bench init "${INIT_ARGS[@]}"; then
      INIT_OK=1
      ok "Inicializado con el gestor clásico (pip)."
    else
      # [Z5] Intento 3: Python 3.12. Es la versión con más rodaje en el
      # ecosistema y con wheels para absolutamente todo.
      warn "Intento 2 fallido. Intento 3: Python 3.12 (máxima compatibilidad)..."
      apartar_bench_roto
      if uv python install 3.12 >/dev/null 2>&1; then
        PY312="$(uv python find 3.12 2>/dev/null || true)"
        if [[ -n "$PY312" && -x "$PY312" ]]; then
          ln -sf "$PY312" "$HOME/.local/bin/python3.12"
          args312=()
          for a in "${INIT_ARGS[@]}"; do
            case "$a" in
              *"/python${PYTHON_VERSION}") args312+=("$HOME/.local/bin/python3.12") ;;
              *) args312+=("$a") ;;
            esac
          done
          if run_step 3600 "bench init (Python 3.12)" bench init "${args312[@]}"; then
            INIT_OK=1
            warn "Inicializado con Python 3.12 en lugar de ${PYTHON_VERSION}."
            warn "Es una desviación de tu guía: anótalo en la documentación."
          fi
        fi
      fi
    fi
  fi

  if (( INIT_OK == 0 )); then
    fail "bench init no completó. Diagnóstico rápido:"
    fail "  Espacio libre: $(df -h "$HOME" 2>/dev/null | tail -1 || echo '?')"
    fail "  Memoria      : $(free -h 2>/dev/null | awk '/Mem:/{print $2" total, "$7" disponible"}' || echo '?')"
    [[ -d "$BENCH_DIR/logs" ]] && { fail "  Últimas líneas de los logs de bench:"; tail -n 15 "$BENCH_DIR"/logs/*.log 2>/dev/null | sed 's/^/      /'; }
    exit 1
  fi

  # Validación real: no basta con el código de salida.
  if [[ ! -d "$BENCH_DIR/apps/frappe" ]]; then
    fail "bench init terminó pero no existe ${BENCH_DIR}/apps/frappe."
    exit 1
  fi
  if [[ ! -x "$BENCH_DIR/env/bin/python" ]]; then
    fail "No se creó el entorno virtual (${BENCH_DIR}/env)."
    exit 1
  fi
  ok "Bench inicializado y verificado (apps/frappe + env/ presentes)."
  paso init OK
fi

# 750 + o+x: el bit de ejecución para 'otros' es lo que permite a www-data
# atravesar el home hasta sites/assets. Sin él, Nginx devuelve 403.
chmod 750 "$HOME"
chmod o+x "$HOME"
ok "Permisos del home: $(stat -c '%a %n' "$HOME" 2>/dev/null || echo '?')"

# =============================================================
#  FASE 5: ESTRATEGIA DE CÓDIGO ("Code First")
# =============================================================
phase "FASE 5: DESCARGA DE APLICACIONES"
cd "$BENCH_DIR"

get_app() {
  local app="$1" branch="$2"
  if [[ -d "apps/${app}" ]]; then
    skip "get-app ${app}"; paso "get_${app}" OK; return 0
  fi
  paso "get_${app}" RUN
  # Una app rota no debe tumbar el despliegue completo.
  if run_step 1800 "get-app ${app} (${branch})" bench get-app --branch "${branch}" "${app}"; then
    ok "${app} descargada."; paso "get_${app}" OK
  else
    paso "get_${app}" ERR
    warn "Falló la descarga de '${app}' (branch ${branch}); continúo."
    FAILED_APPS+=("${app}:get-app")
  fi
}

# Sólo las aplicaciones que eligió el operador en la pregunta 10/11.
APPS_SEL="${APPS_SEL:-erpnext hrms lending wiki}"
info "Aplicaciones seleccionadas: ${APPS_SEL:-(ninguna)}"
for _app in ${APPS_DISPONIBLES:-erpnext hrms lending wiki}; do
  case " ${APPS_SEL} " in
    *" ${_app} "*)
      if [[ "$_app" == "wiki" ]]; then get_app wiki "${WIKI_BRANCH:-master}"
      else get_app "$_app" "${FRAPPE_BRANCH}"; fi ;;
    *)
      # NA = no aplicable: no se descarga y no penaliza el progreso.
      paso "get_${_app}" NA
      paso "inst_${_app}" NA
      info "'${_app}' no seleccionada; se omite." ;;
  esac
done

# =============================================================
#  FASE 6.1: CREACIÓN DEL SITIO
# =============================================================
paso site RUN
phase "FASE 6.1: SITIO ${SITE_NAME}"
cd "$BENCH_DIR"

if [[ -d "sites/${SITE_NAME}" ]]; then
  skip "new-site ${SITE_NAME}"
else
  # Los flags de new-site cambian entre versiones de bench. Los sondeamos
  # UNA vez y armamos la invocación correcta; la v1 reintentaba a ciegas y
  # dejaba la base de datos a medio crear.
  NS_HELP="$(bench new-site --help 2>&1 || true)"
  NS_ARGS=("${SITE_NAME}")
  if grep -q -- '--mariadb-root-password' <<<"$NS_HELP"; then
    NS_ARGS+=(--mariadb-root-password "${DB_ROOT_PASS}")
  elif grep -q -- '--db-root-password' <<<"$NS_HELP"; then
    NS_ARGS+=(--db-root-password "${DB_ROOT_PASS}")
  else
    NS_ARGS+=(--mariadb-root-password "${DB_ROOT_PASS}")
  fi
  # El prompt "Enter mysql super user [root]:" aparece porque frappe pide el
  # USUARIO de la base de datos aparte de la contraseña. Sin este flag se
  # queda esperando una respuesta que nadie va a escribir.
  if grep -q -- '--db-root-username' <<<"$NS_HELP"; then
    NS_ARGS+=(--db-root-username root)
  elif grep -q -- '--mariadb-root-username' <<<"$NS_HELP"; then
    NS_ARGS+=(--mariadb-root-username root)
  fi
  NS_ARGS+=(--admin-password "${ADMIN_PASS}")
  # Fuerza al usuario de la BD del sitio a usar contraseña en vez de socket.
  if grep -q -- '--no-mariadb-socket' <<<"$NS_HELP"; then
    NS_ARGS+=(--no-mariadb-socket)
  fi
  if ! run_step 1200 "new-site ${SITE_NAME}" bench new-site "${NS_ARGS[@]}"; then
    fail "No se pudo crear el sitio. Causa más común: credenciales de MariaDB."
    fail "Prueba a mano:  mariadb -u root -p -h 127.0.0.1 -e 'SELECT 1'"
    exit 1
  fi
  ok "Sitio '${SITE_NAME}' creado."
fi

bench use "${SITE_NAME}"
paso site OK

# =============================================================
#  FASE 6.3: EL PROBLEMA DE LAS DOS TERMINALES
#  No podemos abrir una segunda sesión SSH: levantamos 'bench start' en
#  background con setsid (grupo de procesos propio), esperamos a que Redis
#  abra el 13000 (lo que HRMS y Wiki necesitan), instalamos y matamos el
#  GRUPO completo. Un 'kill $PID' a secas dejaría honcho y los 3 redis vivos.
# =============================================================
phase "FASE 6.3: INSTALACIÓN DE APPS CON SERVICIOS TEMPORALES"

BENCH_LOG="$HOME/bashcore-bench-start.log"
BENCH_PID=""

stop_bench() {
  # Aislamiento real: 'set +e' sin 'trap - ERR' no evita que el trap dispare.
  set +e
  trap - ERR
  if [[ -n "$BENCH_PID" ]] && kill -0 "$BENCH_PID" 2>/dev/null; then
    info "Apagando el 'bench start' temporal (PGID ${BENCH_PID})..."
    kill -TERM -- "-${BENCH_PID}" 2>/dev/null || kill -TERM "$BENCH_PID" 2>/dev/null
    sleep 5
    kill -KILL -- "-${BENCH_PID}" 2>/dev/null
  fi
  # Barrido de huérfanos.
  pkill -u "$(id -u)" -f 'honcho'                 2>/dev/null
  pkill -u "$(id -u)" -f 'redis.*config/redis'    2>/dev/null
  pkill -u "$(id -u)" -f 'frappe-bench.*socketio' 2>/dev/null
  sleep 2
  ok "Servicios temporales detenidos."
  set -e
  # shellcheck disable=SC2064  # ERR_TRAP tiene comillas simples: $?/$LINENO no se expanden aquí
  trap "$ERR_TRAP" ERR
}
# Garantiza el apagado aunque una app falle a mitad de camino.
trap 'stop_bench' EXIT

info "Levantando servicios en background (Redis 11000/12000/13000)..."
cd "$BENCH_DIR"
setsid bench start > "$BENCH_LOG" 2>&1 &
BENCH_PID=$!
ok "PID/PGID ${BENCH_PID}. Log: ${BENCH_LOG}"

# Espera activa (mejor que un 'sleep 10' a ciegas).
READY=0
for i in {1..40}; do
  sleep 2
  if (echo > /dev/tcp/127.0.0.1/13000) 2>/dev/null; then
    READY=1; ok "Redis cache respondiendo tras $((i*2))s."; break
  fi
  if ! kill -0 "$BENCH_PID" 2>/dev/null; then
    fail "'bench start' murió. Últimas líneas de ${BENCH_LOG}:"
    tail -n 20 "$BENCH_LOG" || true
    exit 1
  fi
done
(( READY == 0 )) && warn "El 13000 no respondió en 80s; intento continuar."

install_app() {
  local app="$1"
  if [[ ! -d "apps/${app}" ]]; then
    warn "'${app}' no está descargada; omito."; paso "inst_${app}" ERR; return 0
  fi
  if bench --site "${SITE_NAME}" list-apps 2>/dev/null | grep -qw "${app}"; then
    skip "install-app ${app}"; paso "inst_${app}" OK; return 0
  fi
  paso "inst_${app}" RUN
  if run_step 1800 "install-app ${app}" bench --site "${SITE_NAME}" install-app "${app}"; then
    ok "${app} instalada."; paso "inst_${app}" OK
  else
    paso "inst_${app}" ERR
    warn "Falló la instalación de '${app}'."
    FAILED_APPS+=("${app}:install-app")
  fi
}

for _app in ${APPS_DISPONIBLES:-erpnext hrms lending wiki}; do
  case " ${APPS_SEL} " in
    *" ${_app} "*) install_app "$_app" ;;
  esac
done

info "Aplicando migraciones pendientes..."
paso migrate RUN
run_step 1800 "bench migrate" bench --site "${SITE_NAME}" migrate && paso migrate OK || { warn "bench migrate reportó errores."; paso migrate ERR; }

# --- Preparativos de la Fase 7 que le corresponden al usuario ---------------
info "Habilitando scheduler y desactivando modo mantenimiento..."
bench --site "${SITE_NAME}" enable-scheduler         || warn "Scheduler no habilitado."
bench --site "${SITE_NAME}" set-maintenance-mode off || warn "Modo mantenimiento no cambiado."

paso build RUN
info "Compilando assets del frontend (esbuild)..."
[[ -n "${NODE_OPTIONS:-}" ]] && info "NODE_OPTIONS=${NODE_OPTIONS}"
if ! run_step 2400 "bench build (assets del frontend)" bench build; then
  warn "'bench build' falló: la UI puede quedar sin estilos."
  warn "Causa más común: falta de memoria. Amplía la RAM del sistema"
  warn "y reintenta con: cd ${BENCH_DIR} && bench build"
  paso build ERR
else
  paso build OK
fi

paso configs RUN
info "Generando configuraciones de Nginx y Supervisor..."
bench setup nginx --yes      || bench setup nginx      || warn "setup nginx con errores."
bench setup supervisor --yes || bench setup supervisor || warn "setup supervisor con errores."
ok "Configuraciones en ${BENCH_DIR}/config/"
paso configs OK

# Apagado explícito (el trap EXIT es solo la red de seguridad).
stop_bench
trap - EXIT

# [F8] Inventario real de lo que quedó instalado en el sitio: la única prueba
# válida de que la Fase 6 terminó bien es preguntárselo a Frappe.
info "Inventario de apps instaladas en ${SITE_NAME}:"
if bench --site "${SITE_NAME}" list-apps > "$HOME/.bashcore_apps" 2>/dev/null; then
  sed 's/^/      /' "$HOME/.bashcore_apps"
  for expected in frappe ${APPS_SEL}; do
    if grep -qw "$expected" "$HOME/.bashcore_apps"; then
      ok "  ${expected}: instalada"
    else
      warn "  ${expected}: NO instalada"
      case " ${FAILED_APPS[*]-} " in
        *" ${expected}:"*) ;;
        *) FAILED_APPS+=("${expected}:ausente") ;;
      esac
    fi
  done
else
  warn "No se pudo obtener el inventario de apps."
fi

if (( ${#FAILED_APPS[@]} > 0 )); then
  printf '%s\n' "${FAILED_APPS[@]}" > "$HOME/.bashcore_failed_apps"
  warn "Componentes con problemas: ${FAILED_APPS[*]}"
else
  rm -f "$HOME/.bashcore_failed_apps"
  ok "Las 5 apps (frappe, erpnext, hrms, lending, wiki) están instaladas."
fi

mark_done userphase
echo -e "\n${GREEN}${BOLD}>>> Fase de usuario completada.${NC}"
USERPHASE

chown "${NEW_USER}:${NEW_USER}" "$USER_SCRIPT"
chmod 700 "$USER_SCRIPT"
ok "Sub-script preparado: ${USER_SCRIPT}"

# --- [S2] Lanzamiento DESACOPLADO de la fase de usuario ----------------------
# El motivo: 'bench init' + 'get-app' + 'install-app' tardan 20-45 min y tienen
# tramos de varios minutos sin imprimir nada. Si el script vive en el primer
# plano de tu sesión SSH, cualquier corte (keepalive, wifi, cierre de laptop)
# se lleva la instalación a medias. Desacoplado, la instalación sobrevive.
LAUNCH_MODE="(no lanzado)"
UP_LOG="${USER_HOME}/bashcore-userphase.log"
UP_RC="${USER_HOME}/.bashcore_userphase.rc"
UP_PID="${USER_HOME}/.bashcore_userphase.pid"
WRAPPER="${USER_HOME}/bashcore-user-run.sh"
SCREEN_NAME="bashcore-frappe"

cat > "$WRAPPER" <<WRAP
#!/usr/bin/env bash
# Envoltorio de la fase de usuario.
echo \$\$ > "${UP_PID}"
rm -f "${UP_RC}"

# [P2] Nada de preguntas. Si un comando intenta pedir credenciales o una
# confirmación, debe FALLAR al instante y dejar rastro en el log, no quedarse
# esperando una tecla que nadie va a pulsar.
export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS=/bin/true
export SSH_ASKPASS=/bin/true
export GIT_CONFIG_PARAMETERS="'core.askpass='"
export DEBIAN_FRONTEND=noninteractive
export PIP_NO_INPUT=1
export PYTHONUNBUFFERED=1
export CI=1
# [A2] Terminal "tonto": ninguna librería intentará dibujar barras de
# progreso, consultar el tamaño del terminal ni emitir códigos de color.
export TERM=dumb
export NO_COLOR=1
export FORCE_COLOR=0
export COLUMNS=120
# [S3] Si algún sudo se escapara a la red de seguridad, que falle al
# instante en vez de abrir /dev/tty y quedarse esperando una tecla.
export SUDO_ASKPASS=/bin/false

# [P1][P3] Entrada cerrada (/dev/null) y salida capturada con 'script': así
# también queda registrado lo que un programa escriba directamente al
# terminal en lugar de a su salida estándar (ahí se perdían los prompts).
if command -v script >/dev/null 2>&1; then
  script -qefc "bash ${USER_SCRIPT}" /dev/null >> "${UP_LOG}" 2>&1 < /dev/null
else
  bash "${USER_SCRIPT}" >> "${UP_LOG}" 2>&1 < /dev/null
fi
echo \$? > "${UP_RC}"
WRAP
chown "${NEW_USER}:${NEW_USER}" "$WRAPPER"
chmod 700 "$WRAPPER"
touch "$UP_LOG"; chown "${NEW_USER}:${NEW_USER}" "$UP_LOG"

user_phase_running() {
  [[ -f "$UP_PID" ]] || return 1
  local pid; pid="$(cat "$UP_PID" 2>/dev/null || true)"
  [[ -n "$pid" ]] || return 1
  kill -0 "$pid" 2>/dev/null
}

launch_user_phase() {
  rm -f "$UP_RC"
  if command -v screen >/dev/null 2>&1; then
    # Sesión screen desacoplada: reenganchable con 'screen -r'.
    su - "$NEW_USER" -c "screen -dmS ${SCREEN_NAME} bash ${WRAPPER}"
    LAUNCH_MODE="screen (${SCREEN_NAME})"
    ok "Lanzado en screen '${SCREEN_NAME}' como ${NEW_USER}."
    info "Consola en vivo:  sudo -u ${NEW_USER} screen -r ${SCREEN_NAME}"
  else
    su - "$NEW_USER" -c "setsid nohup bash ${WRAPPER} >/dev/null 2>&1 &"
    LAUNCH_MODE="setsid/nohup"
    ok "Lanzado con setsid/nohup como ${NEW_USER}."
  fi
  sleep 5
}

# [S3] Supervisión con latido: distingue "trabajando en silencio" de "colgado".
monitor_user_phase() {
  local started size last_size=-1 quiet=0 elapsed pid tpid rc last_mb=0 stuck=0
  started="$(date +%s)"
  pid="$(cat "$UP_PID" 2>/dev/null || echo '?')"
  last_mb="$(bench_size_mb)"
  info "Proceso desacoplado vía ${LAUNCH_MODE} (PID ${pid}). Log: ${UP_LOG}"
  info "Comprobación independiente desde otra sesión: bash bashcore-esta-vivo.sh ${NEW_USER}"
  info "Si pierdes la conexión, la instalación CONTINÚA. Relanza este script"
  info "y se reengancha automáticamente al proceso en curso."
  echo

  # [P4] Ya no se vuelca el log en pantalla: el detalle vive en el archivo y
  # aquí se muestra únicamente el avance. Se mantiene un "espejo" silencioso
  # al log principal para que quede todo registrado en un solo sitio.
  tail -n 0 -F "$UP_LOG" >> "${LOG_FILE}.detalle" 2>/dev/null &
  tpid=$!
  say "\n"
  render_progreso 0

  local tick=0
  while :; do
    [[ -f "$UP_RC" ]] && break
    sleep 5
    tick=$((tick+1))
    elapsed=$(( ($(date +%s) - started) / 60 ))
    render_progreso "$elapsed"
    # Al log, una línea de resumen cada 2 minutos (sin códigos de control).
    (( tick % 24 == 0 )) && log_progreso "$elapsed"
    (( tick % 4 != 0 )) && continue    # el resto de comprobaciones cada 20 s
    size="$(stat -c%s "$UP_LOG" 2>/dev/null || echo 0)"
    if [[ "$size" == "$last_size" ]]; then
      quiet=$((quiet + 1))
      # Cada 3 min de silencio, medimos el DISCO: es la prueba de avance.
      if (( quiet % 36 == 0 )) && user_phase_running; then
        CARD_LINES=0   # tras escribir avisos, la tarjeta se redibuja abajo
        local cur_mb delta
        cur_mb="$(bench_size_mb)"
        delta=$(( cur_mb - last_mb ))
        if (( delta > 0 )); then
          # Silencioso pero escribiendo: exactamente lo que hace yarn install.
          ok "Trabajando en silencio: frappe-bench creció +${delta}MB (${cur_mb}MB) en $((quiet*20/60)) min. Total ${elapsed} min."
          stuck=0
        else
          stuck=$((stuck + 1))
          warn "Sin salida NI crecimiento en disco desde $((quiet*20/60)) min (total ${elapsed} min):"
          pressure_report
          # [P7] 0% de CPU + sin hijos = lectura bloqueante, no falta de recursos.
          local cpu_sum
          cpu_sum="$(ps -u "$NEW_USER" -o pcpu= --no-headers 2>/dev/null | awk '{s+=$1} END{printf "%.0f", s}')"
          if grep -q "\[sudo\] password for" "$UP_LOG" 2>/dev/null; then
            warn "        >> HAY UN PROMPT DE SUDO ESPERANDO EN LA CONSOLA."
            warn "           Desbloquéalo: sudo -u ${NEW_USER} screen -r ${SCREEN_NAME}"
            warn "           (escribe la contraseña del usuario y pulsa Enter)"
          fi
          if [[ "${cpu_sum:-0}" == "0" ]]; then
            warn "        >> 0% de CPU: el proceso NO trabaja, está BLOQUEADO."
            warn "        >> Con recursos suficientes, esto suele ser un comando"
            warn "           esperando una respuesta. El log completo está en:"
            warn "           ${UP_LOG}"
          fi
          # [V4] Nada de esperar al timeout de 60 min: 20 min sin escribir
          # un solo byte es un cuelgue real, y ya sabemos por qué suele ser.
          if (( stuck >= 7 )); then
            kill "$tpid" 2>/dev/null || true
            fail "20 minutos sin salida y sin escribir en disco: está CONGELADO."
            fail "Causa más frecuente en un CT: memoria agotada sin swap; el"
            fail "cgroup estrangula los procesos y se quedan quietos en lugar"
            fail "de morir. Revisa el informe de presión de arriba."
            fail ""
            fail "Solución habitual: ampliar memoria y swap desde el anfitrión"
            fail "y reiniciar el sistema."
            fail "Después relanza este script: reanuda y aparta el bench roto."
            fail "Generando el paquete de diagnóstico automáticamente..."
            bash "$0" --diag 2>/dev/null | tail -6 | sed 's/^/      /' || true
            return 1
          fi
        fi
        last_mb="$cur_mb"
      fi
    else
      quiet=0; stuck=0; last_size="$size"
    fi
    if ! user_phase_running && [[ ! -f "$UP_RC" ]]; then
      sleep 10
      if [[ ! -f "$UP_RC" ]]; then
        kill "$tpid" 2>/dev/null || true
        fail "El proceso de la fase de usuario desapareció sin dejar código de salida."
        fail "Últimas 30 líneas de ${UP_LOG}:"
        tail -n 30 "$UP_LOG" 2>/dev/null | sed 's/^/      /' || true
        fail "Generando el paquete de diagnóstico automáticamente..."
        bash "$0" --diag 2>/dev/null | tail -6 | sed 's/^/      /' || true
        return 1
      fi
    fi
  done

  # 'tail -F' va por detrás del archivo: si lo matamos en cuanto aparece el
  # código de salida, las últimas líneas (justo las que importan cuando algo
  # falla) nunca llegan al log principal. Le damos tiempo a alcanzar el final.
  sleep 3
  elapsed=$(( ($(date +%s) - started) / 60 ))
  render_progreso "$elapsed"
  log_progreso "$elapsed"
  kill "$tpid" 2>/dev/null || true
  wait "$tpid" 2>/dev/null || true
  rc="$(cat "$UP_RC" 2>/dev/null || echo 1)"
  # Y dejamos constancia de dónde está el log completo e íntegro.
  info "Log íntegro de la fase de usuario: ${UP_LOG} ($(wc -l < "$UP_LOG" 2>/dev/null || echo '?') líneas)"
  elapsed=$(( ($(date +%s) - started) / 60 ))
  if [[ "$rc" == "0" ]]; then
    ok "Fase de usuario completada en ${elapsed} min."
    return 0
  fi
  fail "La fase de usuario terminó con código ${rc} tras ${elapsed} min."
  analizar_fallo
  fail "Últimas 40 líneas de ${UP_LOG}:"
  tail -n 40 "$UP_LOG" 2>/dev/null | sed 's/^/      /' || true
  fail "Generando el paquete de diagnóstico automáticamente..."
  bash "$0" --diag 2>/dev/null | tail -6 | sed 's/^/      /' || true
  return 1
}

if is_done fase456; then
  skip "Fases 3.2, 4, 5 y 6 (usuario)"
elif user_phase_running; then
  # Reengancharse en lugar de lanzar un duplicado.
  warn "Ya hay una fase de usuario en curso (PID $(cat "$UP_PID")): me reengancho."
  if monitor_user_phase; then
    mark_done fase456
  else
    exit 1
  fi
else
  info "Preparando la ejecución como '${NEW_USER}'..."
  say "${YELLOW}  bench init + get-app + install-app: 20-45 min.\n"
  say "  Se ejecuta desacoplado: puedes cerrar la sesión sin romper nada.${NC}\n\n"
  actividad ""   # la fase de usuario informa por su propio log
  launch_user_phase
  if monitor_user_phase; then
    mark_done fase456
  else
    exit 1
  fi
fi

# =============================================================================
#  FASE 7: PASE A PRODUCCIÓN Y SEGURIDAD WEB  (CIS NGINX v3.0.0)
# =============================================================================
avance prod RUN
actividad "pase a producción (Nginx y Supervisor)"
phase "FASE 7: PASE A PRODUCCIÓN"

if is_done fase7_ansible; then
  skip "Ansible"
else
  info "Instalando Ansible..."
  apt_do install -y ansible || warn "Ansible no se instaló (no es bloqueante)."
  mark_done fase7_ansible
fi

# --- 7.1 Puentes globales ---------------------------------------------------
# pipx dejó el binario en /home/USUARIO/.local/bin/bench. Al usar sudo, Linux
# resetea el $PATH a los directorios "seguros" del sistema y no lo encuentra:
# de ahí el "command not found" con sudo y el funcionamiento sin sudo.
info "Creando enlaces simbólicos globales..."
if [[ -x "${USER_HOME}/.local/bin/bench" ]]; then
  mkdir -p "$USRLOCALBIN"
  ln -sf "${USER_HOME}/.local/bin/bench" "${USRLOCALBIN}/bench"
  ok "bench -> $(readlink -f "${USRLOCALBIN}/bench" 2>/dev/null || echo '?')"
else
  fail "No existe ${USER_HOME}/.local/bin/bench: la Fase 4 no terminó bien."
  exit 1
fi

# Supervisor necesita 'node' en un PATH global para ejecutar Socket.io.
# [v16.0.7] Ya no se depende de ~/.bashcore_node_path: ese archivo lo borraba
# la limpieza final, así que en una reejecución la Fase 7.1 se quedaba sin
# fuente y Socket.io acababa en BACKOFF sin que nada más lo notara.
if NODE_PATH_BIN="$(enlazar_node)"; then
  ok "node -> ${NODE_PATH_BIN}  (enlazado en ${USRBIN}/node y ${USRLOCALBIN}/node)"
else
  fail "No encontré el binario de node por ninguna vía."
  fail "Socket.io (chat, notificaciones y progreso en vivo) NO arrancará."
  fail "Compruébalo con:  su - ${NEW_USER} -c 'command -v node'"
fi

# --- [ARM] Workers de gunicorn acordes a la placa ---------------------------
# bench crea núcleos×2+1 workers (9 en una Pi 5) y cada uno ocupa ~200 MB.
# Se deja uno por cada 2 GB de RAM (4 con 8 GB). Va en common_site_config.json,
# así que sobrevive a 'bench setup supervisor' y a '--reparar'.
ARM_CFG="${BENCH_DIR}/sites/common_site_config.json"
if [[ "$ARCH" == "arm64" && -f "$ARM_CFG" ]]; then
  ARM_MAX=$(( $(nproc 2>/dev/null || echo 1) * 2 + 1 ))
  ARM_WORKERS=$(( (MEM_MB + 1023) / 2048 ))
  (( ARM_WORKERS < 2 )) && ARM_WORKERS=2
  (( ARM_WORKERS > ARM_MAX )) && ARM_WORKERS=$ARM_MAX
  if python3 - "$ARM_CFG" "$ARM_WORKERS" <<'PYGW'
import json, os, shutil, sys
ruta, n = sys.argv[1], int(sys.argv[2])
with open(ruta, encoding="utf-8") as f:
    cfg = json.load(f)
cfg["gunicorn_workers"] = n
tmp = ruta + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=1, sort_keys=True)
    f.write("\n")
shutil.copymode(ruta, tmp)
os.replace(tmp, ruta)
PYGW
  then
    chown "${NEW_USER}:${NEW_USER}" "$ARM_CFG"
    ok "gunicorn_workers = ${ARM_WORKERS} (bench habría puesto ${ARM_MAX})."
  else
    warn "No pude fijar gunicorn_workers; bench usará ${ARM_MAX}."
  fi
fi

# --- 7.2 bench setup production --------------------------------------------
if is_done fase7_production; then
  skip "bench setup production"
else
  info "Ejecutando 'bench setup production ${NEW_USER}'..."
  cd "$BENCH_DIR"
  if bench setup production "$NEW_USER" --yes; then
    ok "Producción configurada."
  else
    warn "'bench setup production' reportó errores; refuerzo manual abajo."
  fi
  # bench corriendo como root puede dejar artefactos con dueño equivocado.
  chown -R "${NEW_USER}:${NEW_USER}" "$BENCH_DIR"
  ok "Propiedad de ${BENCH_DIR} normalizada."
  mark_done fase7_production
fi

# --- 7.3 Hardening de Nginx (CIS 2.5.1, 5.3.1, 5.3.2) ----------------------
info "Inyectando cabeceras de seguridad en Nginx..."
NGINX_MAIN="${ETC}/nginx/nginx.conf"
mkdir -p "${ETC}/nginx/conf.d"
[[ -f "$NGINX_MAIN" ]] && cp -n "$NGINX_MAIN" "${NGINX_MAIN}.bashcore.bak" 2>/dev/null || true

if [[ -f "$NGINX_MAIN" ]] && grep -qE '^\s*include\s+/etc/nginx/conf\.d/\*\.conf;' "$NGINX_MAIN"; then
  # Ruta preferida: conf.d ya se incluye DENTRO del bloque http, así que un
  # snippet propio es idempotente y sobrevive a las actualizaciones del paquete.

  # [v2.3.0] Las versiones antiguas de este script inyectaban el hardening
  # DENTRO de nginx.conf (bloque BASHCORE-HARDENING). Si ese bloque sigue ahí
  # y además escribimos el snippet de conf.d, 'server_tokens' queda definido
  # dos veces en el mismo contexto http y nginx muere al arrancar con:
  #     "server_tokens" directive is duplicate in .../00-bashcore-hardening.conf:6
  # El snippet de conf.d es la ruta buena, así que el incrustado se retira.
  if grep -q 'BASHCORE-HARDENING' "$NGINX_MAIN" 2>/dev/null; then
    cp -n "$NGINX_MAIN" "${NGINX_MAIN}.antes-de-limpiar" 2>/dev/null || true
    sed -i '\|--- BASHCORE-HARDENING|,\|--- /BASHCORE-HARDENING ---|d' "$NGINX_MAIN"
    ok "Retirado el hardening incrustado en nginx.conf (ahora vive en conf.d)."
  fi
  cat > "${ETC}/nginx/conf.d/00-bashcore-hardening.conf" <<'NGXSEC'
# ==========================================================
#  Hardening HTTP - CIS NGINX Benchmark v3.0.0
#  Contexto: http { }  (incluido vía conf.d/*.conf)
# ==========================================================
# (CIS 2.5.1) 'server_tokens' NO se escribe aquí: se añade justo después de
# este heredoc y sólo si nadie más lo ha definido ya. Es una directiva única
# por contexto y duplicarla impide que nginx arranque.

# (CIS 5.3.1) Anti-Clickjacking
add_header X-Frame-Options SAMEORIGIN always;

# (CIS 5.3.2) Anti-MIME sniffing
add_header X-Content-Type-Options nosniff always;

# Filtro XSS para navegadores antiguos
add_header X-XSS-Protection "1; mode=block" always;

# Control de fuga de referrers
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
NGXSEC
  # [v2.3.0] 'server_tokens' es única por contexto. Se comprueba DESPUÉS de
  # escribir el snippet (que ya no la trae) y sobre toda la configuración.
  if grep -rqsE '^[[:space:]]*server_tokens' "$NGINX_MAIN" "${ETC}/nginx/conf.d/" 2>/dev/null; then
    info "'server_tokens' ya estaba definido; no se duplica (rompería nginx -t)."
  else
    printf '\n# (CIS 2.5.1) Ocultar la versión del servidor\nserver_tokens off;\n' \
      >> "${ETC}/nginx/conf.d/00-bashcore-hardening.conf"
    ok "server_tokens off (CIS 2.5.1)."
  fi
  # La configuración que genera Frappe usa 'access_log ... main;' y el paquete
  # de nginx de Ubuntu NO define ese formato (el de nginx.org sí). Sin esto,
  # 'nginx -t' falla con: unknown log format "main".
  # Se comprueba antes: un log_format duplicado también rompe nginx.
  if grep -rqs '^\s*log_format\s\+main' "${ETC}/nginx/nginx.conf" "${ETC}/nginx/conf.d/" 2>/dev/null; then
    info "El formato de log 'main' ya está definido; no se duplica."
  else
    cat >> "${ETC}/nginx/conf.d/00-bashcore-hardening.conf" <<'NGXLOG'

# Formato que espera la configuración de Frappe (Ubuntu no lo define).
log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                '$status $body_bytes_sent "$http_referer" '
                '"$http_user_agent" "$http_x_forwarded_for"';
NGXLOG
    ok "Formato de log 'main' definido (lo exige la config de Frappe)."
  fi
  ok "Snippet: ${ETC}/nginx/conf.d/00-bashcore-hardening.conf"
elif [[ -f "$NGINX_MAIN" ]]; then
  if grep -q 'BASHCORE-HARDENING' "$NGINX_MAIN"; then
    info "Cabeceras ya inyectadas en nginx.conf."
  else
    awk '
      /^[[:space:]]*http[[:space:]]*\{/ && !done {
        print
        print "\t# --- BASHCORE-HARDENING (CIS NGINX v3.0.0) ---"
        print "\tserver_tokens off;"
        print "\tadd_header X-Frame-Options SAMEORIGIN always;"
        print "\tadd_header X-Content-Type-Options nosniff always;"
        print "\tadd_header X-XSS-Protection \"1; mode=block\" always;"
        print "\t# --- /BASHCORE-HARDENING ---"
        done = 1; next
      }
      { print }
    ' "$NGINX_MAIN" > /tmp/nginx.conf.new
    mv /tmp/nginx.conf.new "$NGINX_MAIN"
    ok "Cabeceras inyectadas en nginx.conf."
  fi
else
  warn "No encontré ${NGINX_MAIN}."
fi

# --- 7.4 Symlinks de Nginx y Supervisor -------------------------------------
info "Verificando enlaces de configuración..."
if [[ -f "${BENCH_DIR}/config/nginx.conf" ]]; then
  ln -sf "${BENCH_DIR}/config/nginx.conf" "${ETC}/nginx/conf.d/frappe-bench.conf"
  ok "Nginx: frappe-bench.conf enlazado."
else
  warn "Falta ${BENCH_DIR}/config/nginx.conf"
fi

# El 'default site' de Ubuntu compite por el puerto 80.
if [[ -e "${ETC}/nginx/sites-enabled/default" ]]; then
  rm -f "${ETC}/nginx/sites-enabled/default"
  ok "Sitio 'default' de Nginx deshabilitado."
fi

# [v16] 'bench setup production' puede abortar y dejar sin generar la
# configuración de Supervisor. En ese caso se genera explícitamente como el
# usuario operativo, que es lo que hace el paso 9.3 de la guía a mano.
if [[ ! -f "${BENCH_DIR}/config/supervisor.conf" ]]; then
  warn "Falta config/supervisor.conf: lo genero explícitamente."
  su - "$NEW_USER" -c "cd '${BENCH_DIR}' && bench setup supervisor --yes" \
    >/dev/null 2>&1 || su - "$NEW_USER" -c "cd '${BENCH_DIR}' && bench setup supervisor" \
    >/dev/null 2>&1 || warn "No se pudo generar supervisor.conf."
  [[ -f "${BENCH_DIR}/config/supervisor.conf" ]] && ok "supervisor.conf generado."
fi
if [[ ! -f "${BENCH_DIR}/config/nginx.conf" ]]; then
  warn "Falta config/nginx.conf: lo genero explícitamente."
  su - "$NEW_USER" -c "cd '${BENCH_DIR}' && bench setup nginx --yes" \
    >/dev/null 2>&1 || warn "No se pudo generar nginx.conf."
  [[ -f "${BENCH_DIR}/config/nginx.conf" ]] && ok "nginx.conf generado."
fi

if [[ -f "${BENCH_DIR}/config/supervisor.conf" ]]; then
  mkdir -p "${ETC}/supervisor/conf.d"
  ln -sf "${BENCH_DIR}/config/supervisor.conf" "${ETC}/supervisor/conf.d/frappe-bench.conf"
  ok "Supervisor: frappe-bench.conf enlazado."
else
  warn "Falta ${BENCH_DIR}/config/supervisor.conf"
fi

# [P6] Despliegue local: registramos el sitio en /etc/hosts para poder
# abrirlo desde el propio servidor sin depender de un DNS ni de un dominio.
if grep -qE "^127\.0\.0\.1[[:space:]]+${SITE_NAME}$" "${ETC}/hosts" 2>/dev/null \
   || grep -qE "[[:space:]]${SITE_NAME}([[:space:]]|$)" "${ETC}/hosts" 2>/dev/null; then
  info "El sitio ya está registrado en ${ETC}/hosts."
else
  printf '127.0.0.1 %s\n' "$SITE_NAME" >> "${ETC}/hosts"
  ok "Registrado '127.0.0.1 ${SITE_NAME}' en ${ETC}/hosts (acceso local)."
fi

info "Validando la configuración de Nginx (nginx -t)..."
if nginx -t; then
  # [BASHCORE-ARRANQUE-v1] enable ANTES de reload: sin esto la unidad
  # puede quedar sin habilitar y el sitio no vuelve tras un reinicio.
  systemctl enable nginx >/dev/null 2>&1 || true
  systemctl reload nginx || systemctl restart nginx
  ok "Nginx recargado."
else
  fail "Configuración de Nginx inválida. Backup: ${NGINX_MAIN}.bashcore.bak"
  fail "Corrige y ejecuta: nginx -t && systemctl reload nginx"
fi

avance prod OK
avance web RUN
info "Registrando los procesos en Supervisor..."
systemctl enable --now supervisor
supervisorctl reread || warn "supervisorctl reread con errores."
supervisorctl update || warn "supervisorctl update con errores."
sleep 8
supervisorctl status || true
avance web OK
mark_done fase7_web

# =============================================================================
#  FASE 7.5: PERSISTENCIA DE ARRANQUE   [BASHCORE-ARRANQUE-v1]
#  Un despliegue que sólo funciona hasta el primer reinicio no está desplegado.
#  Aquí se garantiza que TODO vuelva solo tras un apagado, limpio o sucio.
# =============================================================================
phase "FASE 7.5: PERSISTENCIA DE ARRANQUE"
actividad "asegurando el arranque automático"

# --- 7.5.1 Habilitar explícitamente cada servicio ---------------------------
# NUNCA se debe confiar en el 'enable' del postinst de los paquetes: en una
# plantilla LXC ese postinst suele correr con policy-rc.d denegando acciones de
# systemd, así que la unidad se instala pero NO queda habilitada. nginx era el
# caso: se recargaba al final del despliegue y nadie volvía a mirarlo.
BC_SVCS=(mariadb redis-server nginx supervisor cron)
for _s in "${BC_SVCS[@]}"; do
  systemctl list-unit-files "${_s}.service" 2>/dev/null | grep -q "^${_s}.service" || continue
  _en="$(systemctl is-enabled "$_s" 2>/dev/null || true)"; _en="${_en%%$'\n'*}"
  if [[ "$_en" == "enabled" || "$_en" == "static" ]]; then
    info "${_s}: ya habilitado en el arranque."
  elif systemctl enable "$_s" >/dev/null 2>&1; then
    ok "${_s}: habilitado en el arranque."
  else
    warn "${_s}: NO se pudo habilitar; tras un reinicio no arrancará solo."
  fi
done

# --- 7.5.2 Orden de arranque (drop-ins, no ediciones de unidades) -----------
# La unidad de supervisor de Ubuntu declara sólo:
#     After=network.target nss-lookup.target
# Así que supervisor lanza los gunicorn y los workers de Frappe ANTES de que
# MariaDB acepte conexiones. Los procesos mueren, supervisor agota sus 3
# 'startretries' en pocos segundos y los deja en FATAL PARA SIEMPRE: el sitio
# responde 502 hasta que alguien entra por SSH a rearrancarlo a mano.
bc_dropin() {   # bc_dropin <unidad> <archivo> <líneas...>
  local _u="$1" _f="$2"; shift 2
  mkdir -p "${ETC}/systemd/system/${_u}.service.d"
  printf '%s\n' "$@" > "${ETC}/systemd/system/${_u}.service.d/${_f}"
  ok "${_u}: drop-in ${_f}"
}

bc_dropin supervisor 10-frappe-orden.conf \
'# bashcore: supervisor NUNCA antes de MariaDB y Redis.' \
'[Unit]' \
'After=network-online.target mariadb.service redis-server.service' \
'Wants=network-online.target mariadb.service' \
'' \
'[Service]' \
'Restart=on-failure' \
'RestartSec=10' \
'TimeoutStartSec=180'

bc_dropin nginx 10-frappe-orden.conf \
'# bashcore: nginx tras supervisor (evita el 502 de los primeros segundos)' \
'# y con reintento si arranca antes de tiempo en un CT con disco lento.' \
'[Unit]' \
'After=network-online.target supervisor.service' \
'Wants=network-online.target' \
'' \
'[Service]' \
'Restart=on-failure' \
'RestartSec=5'

bc_dropin mariadb 10-frappe-arranque.conf \
'[Service]' \
'# "infinity" rompe dentro de LXC: alto pero finito.' \
'LimitNOFILE=1048576' \
'Restart=on-failure' \
'RestartSec=10'

if systemctl list-unit-files redis-server.service 2>/dev/null | grep -q '^redis-server.service'; then
  bc_dropin redis-server 10-frappe-arranque.conf \
  '[Service]' \
  'Restart=always' \
  'RestartSec=5'
fi

# --- 7.5.3 Reintentos de los programas de Supervisor ------------------------
# La plantilla de Frappe deja startretries=3 y startsecs por defecto: en el
# arranque de un CT con disco compartido eso se agota antes de que la BD esté
# lista. OJO: 'bench setup supervisor' regenera el archivo y borra el ajuste.
BC_SUPCONF="${BENCH_DIR}/config/supervisor.conf"
if [[ -f "$BC_SUPCONF" ]] && command -v python3 >/dev/null 2>&1; then
  python3 - "$BC_SUPCONF" <<'BCPYSUP' || warn "No se pudieron ampliar los reintentos de supervisor."
import re, sys, shutil
p = sys.argv[1]
src = open(p, encoding='utf-8').read()
if 'bashcore-arranque' in src:
    sys.exit(0)
shutil.copy2(p, p + '.antes-de-arranque')
out = []
for b in re.split(r'(?m)^(?=\[)', src):
    if b.startswith('[program:'):
        c = b.rstrip('\n')
        for k in ('startretries=10', 'startsecs=10'):
            name = k.split('=')[0]
            if re.search(r'(?m)^%s\s*=' % name, c):
                c = re.sub(r'(?m)^%s\s*=.*$' % name, k, c)
            else:
                c += '\n' + k
        b = c + '\n\n'
    out.append(b)
open(p, 'w', encoding='utf-8').write(
    '; bashcore-arranque: startretries=10 / startsecs=10.\n'
    '; 3 reintentos se agotaban antes de que MariaDB estuviera lista.\n'
    '; "bench setup supervisor" REGENERA este archivo y borra el ajuste.\n'
    + ''.join(out))
BCPYSUP
  chown "${NEW_USER}:${NEW_USER}" "$BC_SUPCONF" 2>/dev/null || true
  ok "Reintentos de arranque ampliados en supervisor.conf."
fi

# --- 7.5.4 Unidad que espera a la BD y levanta el grupo de Frappe ----------
# 'After=mariadb.service' garantiza que systemd LANZÓ MariaDB, no que la base
# de datos esté lista: tras un apagado sucio, la recuperación de InnoDB tarda
# decenas de segundos. Esta unidad espera de verdad y luego rearranca el grupo.
cat > "${USRLOCALBIN}/frappe-boot-wait.sh" <<'BCWAITEOF'
#!/usr/bin/env bash
# Generado por bashcore-frappe (FASE 7.5). Red de seguridad de arranque.
set -u
LOG=/var/log/frappe-boot.log
say() { printf '%s  %s\n' "$(date -Is)" "$*" >> "$LOG"; }
say "=== frappe-boot: inicio ==="

listo=0
for i in $(seq 1 60); do
  out="$(mariadb -u __probe__ -p__probe__ -h 127.0.0.1 -e 'SELECT 1' 2>&1)"
  case "$out" in *"Access denied"*|*"using password"*) listo=1; break ;; esac
  if [ -S /run/mysqld/mysqld.sock ] || [ -S /var/run/mysqld/mysqld.sock ]; then
    mariadb-admin --protocol=socket ping >/dev/null 2>&1 && { listo=1; break; }
  fi
  sleep 5
done
[ "$listo" = "1" ] && say "MariaDB lista." || say "AVISO: MariaDB no respondió en 5 min."

systemctl is-active --quiet supervisor || { say "arranco supervisor"; systemctl start supervisor >/dev/null 2>&1; }
# 'systemctl start' vuelve cuando el proceso EXISTE, no cuando su socket
# acepta peticiones. Con 'sleep 5' a ciegas, el primer supervisorctl fallaba
# con:  FileNotFoundError ... supervisor/xmlrpc.py line: 557
for i in $(seq 1 30); do
  supervisorctl pid >/dev/null 2>&1 && break
  sleep 2
done

# Red de seguridad: si nvm cambió de versión, el enlace global queda colgando
# y Socket.io no arranca. Se deja constancia en el log del arranque.
if [ ! -x /usr/bin/node ]; then
  say "AVISO: /usr/bin/node no es ejecutable; Socket.io fallará. Ejecuta: bash <script> --reparar"
fi

supervisorctl reread      >>"$LOG" 2>&1
supervisorctl update      >>"$LOG" 2>&1
supervisorctl restart all >>"$LOG" 2>&1
sleep 10
say "--- estado de supervisor ---"
supervisorctl status >>"$LOG" 2>&1

if nginx -t >/dev/null 2>&1; then
  systemctl is-active --quiet nginx || { say "arranco nginx"; systemctl start nginx >>"$LOG" 2>&1; }
else
  say "ERROR: nginx -t falla; no arranco nginx:"; nginx -t >>"$LOG" 2>&1
fi

SITE="$(cat /etc/frappe-boot-site 2>/dev/null || true)"
if [ -n "$SITE" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${SITE}" http://127.0.0.1/ 2>/dev/null)"
  say "HTTP local para ${SITE}: ${code}"
fi
say "=== frappe-boot: fin ==="
exit 0
BCWAITEOF
chmod 750 "${USRLOCALBIN}/frappe-boot-wait.sh"
printf '%s\n' "$SITE_NAME" > "${ETC}/frappe-boot-site"

cat > "${ETC}/systemd/system/frappe-boot.service" <<BCUNITEOF
# Generado por bashcore-frappe (FASE 7.5).
[Unit]
Description=Frappe: espera a MariaDB y levanta el grupo de Supervisor
After=network-online.target mariadb.service redis-server.service supervisor.service
Wants=network-online.target mariadb.service supervisor.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${USRLOCALBIN}/frappe-boot-wait.sh
TimeoutStartSec=420

[Install]
WantedBy=multi-user.target
BCUNITEOF

systemctl daemon-reload || true
if systemctl enable frappe-boot.service >/dev/null 2>&1; then
  ok "frappe-boot.service instalada y habilitada."
else
  warn "frappe-boot.service no se pudo habilitar."
fi

# --- 7.5.5 Recordatorio del nodo Proxmox -----------------------------------
if (( IS_CT )); then
  warn "CT detectado: si el contenedor no arranca con el nodo, nada de esto"
  warn "sirve. EN EL HOST Proxmox:  pct set <VMID> --onboot 1"
fi
mark_done fase7_arranque

# =============================================================================
#  FASE 7.6: HTTPS
#  [H1]
#  Va al final, con Nginx ya sirviendo el sitio: Let's Encrypt necesita que
#  /.well-known/ responda por el puerto 80. Si falla, la instalación NO se
#  da por fallida: el sitio funciona por HTTP y el operador decide si seguir.
# =============================================================================
if [[ "${HTTPS_MODO:-http}" != "http" ]]; then
  phase "FASE 7.6: HTTPS (${HTTPS_MODO})"
  # El checkpoint lleva el modo: si en una reanudación se elige otro, se aplica.
  if is_done "fase7_https_${HTTPS_MODO}"; then
    skip "HTTPS ${HTTPS_MODO}"
  else
    avance https RUN
    actividad "configurando HTTPS (${HTTPS_MODO})"
    # La tarjeta se repinta cada 3 s y taparía los mensajes y la pregunta.
    ticker_off; CARD_LINES=0
    say "\n"
    while :; do
      if https_activar "$HTTPS_MODO" "$BENCH_DIR" "$SITE_NAME" "$NEW_USER" "${HTTPS_EMAIL:-}"; then
        mark_done "fase7_https_${HTTPS_MODO}"
        avance https OK
        break
      fi
      if [[ "$HTTPS_MODO" != "letsencrypt" ]]; then
        warn "No se pudo activar HTTPS: el sitio sigue por HTTP. Más tarde: bash $0 --https"
        avance https ERR
        break
      fi
      say "\n  ${YELLOW}${BOLD}Let's Encrypt no emitió el certificado.${NC} El sitio funciona por HTTP.\n\n"
      say "    ${BOLD}1${NC}) Continuar con el sitio en HTTP   (HTTPS después: bash $0 --https)\n"
      say "    ${BOLD}2${NC}) Reintentar                      (tras corregir el DNS o los puertos)\n"
      say "    ${BOLD}3${NC}) Detener la instalación aquí     (relanza el mismo comando para seguir)\n"
      HTTPS_DECISION=""
      while [[ -z "$HTTPS_DECISION" ]]; do
        say "\n  > "
        # La entrada del script está cerrada desde la confirmación
        # (exec 0</dev/null, para que nada se quede esperando una tecla):
        # la respuesta se lee de la terminal. Sin terminal no hay a quién
        # preguntar y se sigue en HTTP, que deja el despliegue completo.
        if (( HAVE_TTY == 1 )) && read -r HTTPS_DECISION </dev/tty; then
          HTTPS_DECISION="$(trim "$HTTPS_DECISION")"
        else
          say "(sin terminal: se continúa en HTTP)\n"
          HTTPS_DECISION=1
        fi
        case "$HTTPS_DECISION" in
          1|2|3) ;;
          *) say "  ${RED}Elige 1, 2 o 3.${NC}\n"; HTTPS_DECISION="" ;;
        esac
      done
      case "$HTTPS_DECISION" in
        2) say "\n"; continue ;;
        3) avance https ERR   # sin esto, la tarjeta del siguiente intento lo daría "en curso"
           warn "Instalación detenida en el certificado. Todo lo anterior queda hecho."
           warn "Corrige el DNS o los puertos y relanza el mismo comando: seguirá desde aquí."
           exit 1 ;;
        *) warn "Se continúa con el sitio en HTTP. HTTPS después: bash $0 --https"
           HTTPS_MODO="http"
           avance https NA
           break ;;
      esac
    done
    ticker_on
  fi
fi

# =============================================================================
#  VALIDACIÓN FINAL Y LIMPIEZA
# =============================================================================
phase "VALIDACIÓN FINAL"

# [S2] Los permisos amplios eran para la instalación. En producción, Frappe
# sólo necesita gestionar sus servicios: reducimos al mínimo imprescindible.
if [[ -f "$SUDOERS_INSTALL" ]]; then
  SUDOERS_FINAL="${ETC}/sudoers.d/99-bashcore-frappe"
  cat > "$SUDOERS_FINAL" <<SUDOFIN
# Permisos mínimos para que Frappe gestione sus propios servicios.
# Generado por bashcore-frappe16 al finalizar el despliegue.
${NEW_USER} ALL=(root) NOPASSWD: $(command -v supervisorctl 2>/dev/null || echo /usr/bin/supervisorctl) *
${NEW_USER} ALL=(root) NOPASSWD: $(command -v systemctl 2>/dev/null || echo /usr/bin/systemctl) * nginx
${NEW_USER} ALL=(root) NOPASSWD: $(command -v nginx 2>/dev/null || echo /usr/sbin/nginx)
${NEW_USER} ALL=(root) NOPASSWD: $(command -v service 2>/dev/null || echo /usr/sbin/service) nginx *
Defaults:${NEW_USER} !requiretty
SUDOFIN
  chmod 440 "$SUDOERS_FINAL"
  if command -v visudo >/dev/null 2>&1 && ! visudo -cf "$SUDOERS_FINAL" >/dev/null 2>&1; then
    rm -f "$SUDOERS_FINAL"
    warn "Los permisos finales de sudo no validaron; se conservan los amplios."
  else
    rm -f "$SUDOERS_INSTALL"
    ok "Permisos de sudo reducidos a lo mínimo (supervisorctl, systemctl, nginx)."
  fi
fi

# El .env contiene la contraseña de la base de datos: se destruye siempre.
if [[ -f "$ENV_FILE" ]]; then
  shred -u "$ENV_FILE" 2>/dev/null || rm -f "$ENV_FILE"
  ok "Archivo temporal de credenciales destruido."
fi
# [v16.0.7] .bashcore_node_path NO se borra: es la fuente que usa la Fase 7.1
# y '--reparar' para recrear /usr/bin/node. Borrarlo dejaba a Socket.io sin
# arreglo posible en la siguiente ejecución. No contiene ningún secreto.
rm -f "${ETC}/needrestart/conf.d/99-bashcore.conf"

VALID_OK=0; VALID_TOTAL=0
check() {
  local desc="$1"; shift
  VALID_TOTAL=$((VALID_TOTAL+1))
  if "$@" >/dev/null 2>&1; then
    ok "${desc}"; VALID_OK=$((VALID_OK+1))
  else
    warn "${desc} -> FALLA"
  fi
}
check "MariaDB activo"        systemctl is-active --quiet mariadb
check "Redis activo"          systemctl is-active --quiet redis-server
check "Nginx activo"          systemctl is-active --quiet nginx
check "Supervisor activo"     systemctl is-active --quiet supervisor
# [v16.0.7] Socket.io caído no rompe el sitio —responde 200 igual— pero deja
# sin notificaciones, chat ni progreso en vivo. Se comprueba aparte.
check "node en el PATH global" test -x /usr/bin/node
check "Socket.io corriendo"   bash -c "supervisorctl status 2>/dev/null | grep -q 'node-socketio.*RUNNING'"
# [BASHCORE-ARRANQUE-v1] Un servicio "activo" ahora no dice NADA sobre si
# volverá tras un reinicio. Lo que fallaba era justo esto.
check "MariaDB arranca solo"    systemctl is-enabled mariadb
check "Redis arranca solo"      systemctl is-enabled redis-server
check "Nginx arranca solo"      systemctl is-enabled nginx
check "Supervisor arranca solo" systemctl is-enabled supervisor
check "Unidad frappe-boot"      systemctl is-enabled frappe-boot.service
check "SSH en puerto ${SSH_PORT}" bash -c "ss -H -tln | grep -q ':${SSH_PORT}[[:space:]]'"
check "Puerto 80 escuchando"  bash -c "ss -H -tln | grep -q ':80[[:space:]]'"
check "Directorio del sitio"  test -d "${BENCH_DIR}/sites/${SITE_NAME}"
check "Login a MariaDB"       mariadb -u root -p"${DB_ROOT_PASS}" -h 127.0.0.1 -e "SELECT 1"

# [H1] El estado real sale de site_config.json, no de la respuesta a la
# pregunta 11: si Let's Encrypt falló y se siguió en HTTP, se valida HTTP.
# Con HTTPS el puerto 80 responde 301 y esa es la respuesta correcta.
https_rutas "$BENCH_DIR" "$SITE_NAME"
if [[ -n "$HTTPS_CRT" ]]; then
  URL_SITIO="https://${SITE_NAME}/"
  check "Puerto 443 escuchando"        bash -c "ss -H -tln | grep -q ':443[[:space:]]'"
  check "Certificado HTTPS vigente"    openssl x509 -checkend 0 -noout -in "$HTTPS_CRT"
  check "HTTP redirige a HTTPS (301)"  test "$(https_codigo_http "$SITE_NAME")" = 301
  HTTP_CODE="$(https_codigo_https "$SITE_NAME")"
else
  URL_SITIO="http://${SITE_NAME}/"
  HTTP_CODE="$(https_codigo_http "$SITE_NAME")"
fi
VALID_TOTAL=$((VALID_TOTAL+1))
if [[ "$HTTP_CODE" =~ ^(200|302|303)$ ]]; then
  ok "El sitio responde en ${URL_SITIO} (${HTTP_CODE})"; VALID_OK=$((VALID_OK+1))
else
  warn "El sitio devolvió ${HTTP_CODE} en ${URL_SITIO}. Revisa: supervisorctl status y ${BENCH_DIR}/logs/"
fi

info "Cabeceras de seguridad en la respuesta:"
if [[ -n "$HTTPS_CRT" ]]; then
  curl -skI --resolve "${SITE_NAME}:443:127.0.0.1" "https://${SITE_NAME}/" 2>/dev/null
else
  curl -sI -H "Host: ${SITE_NAME}" http://127.0.0.1/ 2>/dev/null
fi | grep -iE 'x-frame-options|x-content-type-options|x-xss-protection|strict-transport-security|^server:' \
   | sed 's/^/    /' || warn "No se pudieron leer las cabeceras."

# [T3] Atajos de bench para el usuario operativo. Si ya estaban, no se
# duplican. Un fallo aquí no toca el despliegue: sólo se avisa.
if instalar_atajos "$NEW_USER" "$USER_HOME"; then
  ok "Atajos de bench ${ATAJOS_ARCHIVO}; bloque en ~/.bashrc ${ATAJOS_BLOQUE}."
else
  warn "No se pudieron instalar los atajos de bench. Más tarde: bash $0 --atajos"
fi

FAILED_LIST=""
if [[ -f "${USER_HOME}/.bashcore_failed_apps" ]]; then
  FAILED_LIST="$(tr '\n' ' ' < "${USER_HOME}/.bashcore_failed_apps")"
fi

# Completamos el archivo de credenciales.
{
  echo "# --- Resumen del despliegue $(date -Is) ---"
  echo "# Acceso SSH .....: ssh -p ${SSH_PORT} ${NEW_USER}@<IP>"
  echo "# URL ............: ${URL_SITIO}"
  echo "# Usuario app ....: Administrator"
  echo "# Bench ..........: ${BENCH_DIR}"
  echo "# Validación .....: ${VALID_OK}/${VALID_TOTAL} comprobaciones OK"
} >> "$CRED_FILE"
chmod 600 "$CRED_FILE"

mark_done completo

# El latido vive en un subshell: su última pasada puede haber quedado varios
# minutos atrás (por eso la barra se quedaba en el 94%). Se detiene y se pinta
# una tarjeta final desde este shell, con el estado real y definitivo.
ticker_off
actividad "despliegue finalizado"
CARD_LINES=0
render_card $(( ($(date +%s) - INICIO_GLOBAL) / 60 ))
say "\n"

# =============================================================================
#  RESUMEN  ([C5] las contraseñas salen SOLO a la terminal, nunca al log)
# =============================================================================
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"

# [H1] Textos del resumen según cómo quedó el acceso web.
if [[ -n "$HTTPS_CRT" ]]; then
  https_cert_info "$HTTPS_CRT"
  ACCESO_TITULO="ACCESO A LA APLICACIÓN (HTTPS)"
  ACCESO_PROBAR="curl -kI --resolve ${SITE_NAME}:443:${SERVER_IP} https://${SITE_NAME}/"
  if [[ "$HTTPS_TIPO" == "letsencrypt" ]]; then
    PEND_HTTPS="HTTPS con Let's Encrypt hasta el ${HTTPS_VENCE}: se renueva solo (certbot.timer)."
  else
    PEND_HTTPS="HTTPS autofirmado hasta el ${HTTPS_VENCE}: el navegador avisará la primera vez.
     Huella SHA-256: ${HTTPS_HUELLA}
     Para que no avise, instala como confiable: ${HTTPS_CRT}"
  fi
else
  ACCESO_TITULO="ACCESO A LA APLICACIÓN (local, sin dominio ni SSL)"
  ACCESO_PROBAR="curl -I -H \"Host: ${SITE_NAME}\" http://${SERVER_IP}/"
  PEND_HTTPS="Sin HTTPS. Para activarlo (Let's Encrypt o autofirmado): bash $0 --https"
fi

echo -e "\n### DESPLIEGUE DE FRAPPE ${FRAPPE_VER} FINALIZADO (${VALID_OK}/${VALID_TOTAL}) ###"

say "\n"
tabla_abre
tabla_titulo "DESPLIEGUE DE FRAPPE ${FRAPPE_VER} FINALIZADO"
tabla_sep
tabla_fila "Validaciones"     "${VALID_OK}/${VALID_TOTAL} correctas"
tabla_fila "Empresa"          "${EMPRESA}"
tabla_fila "Sistema"          "$(so_actual)"
if [[ "$ARCH" == "arm64" ]]; then   # [ARM]
  tabla_fila "Arquitectura"   "arm64${ARM_PLACA:+ · ${ARM_PLACA}}"
fi
tabla_fila "Frappe"           "${FRAPPE_BRANCH}"
tabla_fila "Aplicaciones"     "$( [[ -f "${USER_HOME}/.bashcore_apps" ]] && apps_bonitas "$(tr '\n' ' ' < "${USER_HOME}/.bashcore_apps")" || apps_bonitas "${APPS_SEL}" )"
tabla_sep
tabla_fila "Sitio"            "${URL_SITIO}"
tabla_fila "IP del servidor"  "${SERVER_IP:-?}"
tabla_fila "Usuario de la app" "Administrator"
tabla_sep
tabla_fila "Acceso SSH"       "ssh -p ${SSH_PORT} ${NEW_USER}@${SERVER_IP}"
tabla_fila "Bench"            "${BENCH_DIR}"
tabla_fila "Log completo"     "${LOG_FILE}"
tabla_fila "Metadatos"        "${CRED_FILE}"
tabla_cierra

say "
$(echo -e "${BOLD}ACCESO AL SERVIDOR${NC}")
  ssh -p ${SSH_PORT} ${NEW_USER}@${SERVER_IP}
  Contraseña de '${NEW_USER}': la que indicaste en la pregunta 3/11

$(echo -e "${BOLD}${ACCESO_TITULO}${NC}")
  Desde el servidor : ${URL_SITIO}   (ya está en /etc/hosts)
  Desde tu PC       : añade esta línea al hosts de tu equipo y abre la URL
                        ${SERVER_IP}  ${SITE_NAME}
                      Windows: C:\\Windows\\System32\\drivers\\etc\\hosts
                      Linux/macOS: /etc/hosts
  Comprobar ahora   : ${ACCESO_PROBAR}
  Usuario  : Administrator
  Password : la que indicaste en la pregunta 8/11

$(echo -e "${BOLD}ARCHIVOS CLAVE${NC}")
  Metadatos    : ${CRED_FILE}   (0600, sin contraseñas)
  Log completo : ${LOG_FILE}    (0600)
  Progreso     : ${STATE_DIR}
  Bench        : ${BENCH_DIR}
  Apps del sitio: $( [[ -f "${USER_HOME}/.bashcore_apps" ]] && tr '\n' ' ' < "${USER_HOME}/.bashcore_apps" || echo '(no disponible)' )

$(echo -e "${BOLD}COMANDOS ÚTILES${NC}")
  bash $0 --status          # pasos completados
  bash $0 --attach          # seguir la instalación en vivo
  bash $0 --diag            # empaquetar logs si algo falla
  sudo -u ${NEW_USER} screen -r ${SCREEN_NAME}   # consola de la instalación
  supervisorctl status
  systemctl is-enabled mariadb redis-server nginx supervisor  # ¿vuelven tras reiniciar?
  journalctl -u frappe-boot -b --no-pager   # arranque de Frappe en este boot
  cat /var/log/frappe-boot.log
  sudo -u ${NEW_USER} bash -lc 'cd ${BENCH_DIR} && bench --site ${SITE_NAME} list-apps'
  tail -f ${BENCH_DIR}/logs/worker.error.log
  atajos    # como ${NEW_USER}: migrate, build, install-app... sin escribir bench --site

$(echo -e "${YELLOW}${BOLD}PENDIENTES RECOMENDADOS${NC}")
  1) Valida el acceso SSH en OTRA terminal ANTES de cerrar esta sesión.
  2) Apunta el DNS de ${SITE_NAME} a ${SERVER_IP}.
  3) ${PEND_HTTPS}
  4) fail2ban:  sudo apt install fail2ban  (jail sshd puerto ${SSH_PORT})
  5) Backups:   bench --site ${SITE_NAME} backup --with-files  (+ cron)
  6) Guarda tus contraseñas en un gestor: el script no las almacena.

"
[[ -n "$FAILED_LIST" ]] && warn "Requieren atención manual: ${FAILED_LIST}"

echo -e "${GREEN}Fin: $(date -Is)${NC}\n"
sleep 1   # deja que tee vacíe el buffer