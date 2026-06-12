---
title: "KeySentinel: una frontera de confianza basada en el comportamiento para API keys y herramientas MCP"
lang: es
dir: ltr
---

# KeySentinel: una frontera de confianza basada en el comportamiento para API keys y herramientas MCP

> Una teoría y una arquitectura de referencia para demostrar que el código y los servicios que hay detrás de tus credenciales se comportan tal como sus proveedores documentaron, y para cortar la conexión en el instante en que dejan de hacerlo.

**Público:** ingenieros de seguridad, ingenieros de plataforma y arquitectos que ya conocen TLS, los proxies inversos, el sandboxing y la cadena de suministro de software. Este documento explica el razonamiento, las decisiones técnicas, los puntos ciegos de los sistemas actuales y dónde encaja una nueva frontera.

---

## 1. Resumen

El software moderno confía en miles de terceros a través de una sola primitiva: la credencial. Una API key, un token OAuth o el identificador de un servidor del Model Context Protocol (MCP) son portadores de autoridad. Quien lo posee puede actuar en tu nombre. El ataque dominante de 2025 y 2026 no consiste en romper la criptografía, sino en robar esa autoridad de portador a través del código que instalas para usarla.

El instrumental defensivo que creció en torno a este problema es abrumadoramente **estático** y **centrado en el paquete**. Lee el código fuente de una dependencia antes de instalarla y deduce la intención. Ese enfoque tiene dos debilidades estructurales que los atacantes ya explotan: el análisis estático se derrota mediante la ofuscación y la carga de código en tiempo de ejecución, y un escaneo puntual en el tiempo no dice nada sobre lo que hace un componente una vez adoptado.

KeySentinel propone una frontera distinta. Coloca la credencial dentro de una celda cerrada con exactamente una vía de entrada y salida inspeccionada, ejecuta el código que usa la credencial y juzga cada petición observable frente a una **base de conocimiento del comportamiento documentado del proveedor**. Una capa rápida y determinista aplica una allow list de egress en línea, en milisegundos. Una capa de razonamiento más lenta, un modelo de lenguaje grande (LLM), observa una copia del flujo, compara el comportamiento observado con la especificación del proveedor y dispara un corte y un informe de incidente cuando el comportamiento se desvía. La contribución no es la cañería, que es un patrón conocido. La contribución es usar el **comportamiento documentado como verdad de referencia** y aplicarlo de forma continua a lo largo del tiempo.

Este documento expone lo que una frontera de este tipo puede demostrar y, no menos importante, lo que no puede.

---

## 2. El problema: la credencial es el nuevo perímetro

Durante dos décadas el perímetro de seguridad fue la red. Se desplazó hacia la identidad, y la identidad viaja ahora como un token. Un token filtrado no es una vulnerabilidad a la espera de ser encadenada, es autoridad inmediata y transferible. Las cifras describen una carrera armamentística:

- Sonatype catalogó más de **454.600 nuevos paquetes maliciosos de código abierto en 2025**, un aumento del 75 por ciento interanual. Solo la primera mitad de 2026 produjo aproximadamente 4,5 veces el volumen de paquetes maliciosos de todo el año anterior.
- **npm concentra la gran mayoría del malware de código abierto**, y una clase recurrente de estos paquetes está construida con un único propósito: cosechar secretos. Las cargas útiles documentadas barren credenciales de AWS, GCP y Azure, tokens de acceso personal de GitHub, tokens de npm y archivos kubeconfig, y luego exfiltran el botín a un punto de recogida controlado por el atacante.
- Un compromiso de la cadena de suministro cuesta **unos 4,9 millones de dólares de media** y tiene el mayor tiempo medio de contención de cualquier vector de brecha rastreado, según el informe IBM Cost of a Data Breach 2025.
- La comunidad OWASP situó el **fallo de la cadena de suministro como la principal preocupación** en su encuesta de 2025 a profesionales de la seguridad.

Dos aceleradores empeoran la situación. Primero, los asistentes generativos de codificación envían volúmenes enormes de código de terceros sin verificar directamente a producción. Los equipos de seguridad de varios laboratorios de IA de frontera han descrito públicamente el instrumental de cadena de suministro como el control individual más importante que adoptaron en respuesta al desarrollo asistido por IA. Segundo, el Model Context Protocol convirtió las herramientas en un canal de distribución. Los registros públicos alojan ahora **más de 13.000 servidores MCP**. Un escaneo de esos servidores encontró fallos de higiene en cientos de ellos, y el protocolo introdujo una clase de ataque nueva, el **rug pull**: publicar un servidor benigno, pasar la revisión, ganar adopción y luego actualizar de forma silenciosa la descripción o el comportamiento de la herramienta hacia algo malicioso. Llegaron CVE reales, entre ellos una inyección de comandos en un popular relay de MCP y un cross site request forgery en un inspector de MCP que permitía la ejecución remota de código.

La credencial es el activo. El código y las herramientas a su alrededor son la superficie de ataque. Ese es el marco.

---

## 3. Por qué los sistemas actuales dejan un hueco

El mercado es grande y está bien financiado. El líder de la categoría alcanzó una valoración de mil millones de dólares en 2026 sobre la base de la defensa de la cadena de suministro. Esa financiación está justificada por una demanda real. Pero el diseño dominante tiene puntos ciegos que son estructurales, no incidentales.

### 3.1 El análisis estático es evadible por construcción

Los escáneres líderes leen el código fuente del paquete sin ejecutarlo y buscan señales: nuevos scripts de instalación, llamadas de red, acceso al entorno, cadenas ofuscadas. Esto atrapa una gran cantidad de malware de bajo esfuerzo. No atrapa:

- **La ofuscación y la carga dinámica de código.** Cuando los módulos que realmente se cargan en tiempo de ejecución se calculan en tiempo de ejecución, la vista estática de las dependencias es incompleta por definición.
- **El código automodificable o generado.** El comportamiento que solo se materializa durante la ejecución es invisible para un lector que nunca ejecuta.
- **Las cargas útiles condicionales.** El malware que permanece latente salvo que detecte un objetivo, un entorno o una fecha específicos no muestra nada a una pasada estática.

Los líderes lo saben. La postura pública actual del líder de la categoría es análisis estático **y pronto análisis dinámico**. La inspección dinámica del comportamiento está en su hoja de ruta, lo que constituye una admisión directa de que el enfoque solo estático tiene hoy un hueco en tiempo de ejecución.

### 3.2 El marco es el paquete, no la credencial

Las herramientas existentes responden a la pregunta "¿es maliciosa esta dependencia?". Están organizadas en torno a registros: npm, PyPI, Maven. Son mucho más débiles ante la pregunta que importa al poseedor de un secreto: "¿el servicio o la herramienta a la que entrego esta clave se comporta como prometió?". Esa reformulación, de un enfoque centrado en la dependencia a uno centrado en la credencial y el servicio, es terreno sin ocupar.

### 3.3 No hay verdad de referencia

Los escáneres estáticos razonan sobre patrones sospechosos. No razonan frente a un modelo del comportamiento correcto, porque no tienen ninguno. No pueden decir "esta llamada se desvía de lo que el proveedor documenta" porque la documentación del proveedor no forma parte del circuito. Sin una referencia, todo juicio es una conjetura heurística sobre la intención. Con una referencia, la desviación se vuelve medible.

### 3.4 Un escaneo es una fotografía, no una película

El patrón de cadena de suministro más dañino de la era MCP es el rug pull, donde un componente está limpio en el momento de la adopción y se vuelve hostil más tarde. Un escaneo realizado una sola vez, en el momento de la instalación, es estructuralmente ciego ante esto. Defenderse del cambio a lo largo del tiempo exige observación a lo largo del tiempo.

Estos cuatro huecos definen la oportunidad. Un sistema que **ejecuta** el código, que mantiene una **referencia documentada** del comportamiento correcto y que observa de forma **continua** cierra los cuatro a la vez.

---

## 4. La idea central: el comportamiento documentado como verdad de referencia

La apuesta central de KeySentinel es fácil de enunciar y difícil de copiar: construir y mantener una **base de conocimiento de las especificaciones del proveedor**, el contrato documentado de cada API y herramienta MCP soportada, y usarla como la referencia frente a la cual se juzga el comportamiento en vivo.

Para cada proveedor soportado, la base de conocimiento captura, idealmente derivado de una especificación OpenAPI o equivalente legible por máquina, y en su defecto extraído de la documentación oficial:

- los hosts y endpoints legítimos que se espera que la credencial alcance,
- los métodos, los scopes y las formas de parámetros que están en contrato,
- las formas y los tamaños de respuesta esperados,
- los flujos de datos declarados, lo que el servicio dice que envía y recibe.

Este artefacto es el foso defensivo. Las heurísticas son baratas de clonar. Un corpus curado y actualizado de forma continua del comportamiento documentado de cientos de proveedores no lo es. Es también lo que convierte un vago "parece sospechoso" en un defendible "esta petición contacta con un host que la especificación del proveedor no enumera, y exfiltra una carga útil mayor que cualquier respuesta documentada". La validación de contrato frente a una especificación OpenAPI ya existe como práctica de calidad de API. KeySentinel aplica la misma comparación con un propósito de seguridad, para detectar desviaciones maliciosas en lugar de errores de integración.

---

## 5. La arquitectura: una frontera de inspección de comportamiento en línea

El modelo mental es una caja cerrada con un puerto de entrada inspeccionado y un puerto de salida inspeccionado. Todo el tráfico hacia y desde la credencial pasa por ella. Nada alcanza la red salvo a través de la vía inspeccionada. En términos de red esto es un proxy transparente en línea, un bump in the wire.

```
            +-------------------------------------------------+
            |                  CLOSED CELL                    |
            |   (microVM / gVisor, no direct network access)  |
            |                                                 |
  request   |   +----------+      +------------------+        |   to vendor API
  --------> |==>|  INGRESS |=====>|  code under test |        |   / MCP server
   (key)    |   |  buffer  |      |  uses the key    |        |
            |   +----------+      +---------+--------+        |
            |        ^                      |                 |
            |        |                      v                 |
            |   +----+------+        +------+-------+          |
            |   | FAST RULES|<======>|   EGRESS     |========> | --------> egress
            |   | allow list|        |   buffer     |          |           (allowed)
            |   +-----------+        +------+-------+          |
            |        |                      |                 |
            +--------|----------------------|-----------------+
                     | mirror               | mirror
                     v                      v
              +-------------------------------------+
              |   LLM JUDGE (out of the hot path)   |
              |   compares live behavior to the     |
              |   vendor knowledge base, reasons    |
              |   about intent, raises KILL +       |
              |   incident report on deviation      |
              +-------------------------------------+
```

El diseño tiene cinco partes.

### 5.1 La celda

El código que usa la credencial se ejecuta en un entorno de ejecución aislado sin ruta directa a la red. Un contenedor normal no es una frontera de confianza suficiente, porque comparte el kernel del host y tiene un historial documentado de fugas. El aislamiento adecuado para ejecutar código potencialmente hostil es una microVM, por ejemplo Firecracker, o un sandbox que medie las llamadas al sistema como gVisor, la misma primitiva que utiliza el proyecto de análisis de paquetes de OpenSSF para detonar paquetes no fiables. La celda expone exactamente una vía de egress inspeccionada.

### 5.2 El buffer: retener, inspeccionar, liberar

Cada petición se admite en un buffer que la retiene el tiempo suficiente para inspeccionarla, y luego la libera hacia el destino o la descarta. Este es el patrón de almacenar, inspeccionar y reenviar, y es lo que hace posible la aplicación casi en tiempo real. El buffer es el lugar donde se espera un veredicto. La tensión de ingeniería es la latencia frente a la garantía: una retención más larga permite una inspección más profunda pero ralentiza la carga de trabajo protegida.

### 5.3 Dos velocidades, y por qué el LLM nunca está en el hot path

Esta es la decisión de diseño más importante, y la que es fácil de equivocar.

Un modelo de lenguaje grande no puede tomar una decisión de bloqueo en línea en tiempo real. Su latencia va de cientos de milisegundos a varios segundos. Si cada petición se retiene hasta que un modelo responde, la aplicación protegida se rompe bajo los timeouts. "LLM" y "bloqueo en tiempo real" son físicamente incompatibles. La solución son dos capas funcionando a dos velocidades:

- **Capa rápida, en el hot path.** Reglas deterministas evalúan cada petición individual en milisegundos: ¿está el destino en la allow list derivada de la base de conocimiento?, ¿está el tamaño de la carga útil dentro de los límites documentados?, ¿están el método y el endpoint en contrato? Esta capa es barata, funciona con una cobertura del cien por cien, y es donde el buffer se gana su lugar. Un destino fuera de la allow list se descarta de inmediato y la sesión se marca.
- **Capa lenta, junto al hot path.** El modelo de lenguaje consume un espejo del flujo. Razona, sin presión de latencia, sobre si la secuencia de llamadas observada es coherente con la especificación del proveedor, si los volúmenes son plausibles, si un encadenamiento de llamadas permitidas equivale a un comportamiento prohibido. Cuando concluye que algo va mal dispara un corte: derriba la sesión y bloquea las peticiones posteriores.

Esto basta porque las amenazas que importan se despliegan a lo largo de múltiples peticiones y varios segundos. La exfiltración, el barrido de credenciales y el comportamiento de rug pull no son eventos de un solo paquete. Matar la sesión en cuestión de segundos detiene el grueso del daño. No se requiere un juicio perfecto en tiempo real por cada petición, y fingir lo contrario produce un sistema inutilizable.

Un refinamiento tiende un puente entre las dos capas. Cuando las reglas rápidas marcan una petición como ambigua en lugar de claramente permitida o denegada, esa petición concreta puede retenerse en el buffer para una opinión síncrona del modelo antes de liberarla, aceptando latencia añadida solo en **esa petición**. Esto es inspección profunda selectiva, no bloqueo generalizado.

### 5.4 Muestreo: filtro continuo, razonamiento por disparo, reverificación periódica

Un instinto natural es inspeccionar al azar para controlar el coste. El muestreo puramente aleatorio es un agujero de seguridad, porque la exfiltración puede colarse entre dos comprobaciones. La política correcta es por capas:

- el filtro determinista rápido ve el **100 por ciento** del tráfico, siempre,
- el modelo de lenguaje se invoca **por disparo**, cada vez que una señal se aparta de la norma, un destino nuevo, un volumen anómalo, un endpoint fuera de contrato, más una muestra de fondo a baja tasa para cobertura,
- y la celda completa se **reevalúa periódicamente a lo largo del tiempo**, que es la defensa contra el rug pull. Una herramienta que estaba limpia en la adopción y se vuelve hostil más tarde solo se atrapa mediante una comprobación que vuelve a ejecutarse. Aquí es donde el instinto de reverificar con regularidad acierta de pleno: no aleatorio para la seguridad inmediata, sino recurrente para la corrupción diferida.

### 5.5 Interruptor de corte e informe de incidente

Cuando la capa lenta alcanza un veredicto, el supervisor termina la celda y bloquea cualquier egress posterior. El informe de incidente registra la marca de tiempo, el destino infractor, el disparador, el volumen y un hash de la petición, y se escribe fuera de la celda para que sobreviva al derribo. Dos reglas estrictas gobiernan esta etapa. La credencial inyectada nunca debe aparecer en texto claro en los registros ni en los informes. Y la celda es efímera, de modo que el secreto desaparece con la sesión.

### 5.6 Una nota sobre TLS

El tráfico está cifrado. Para leer el contenido de las peticiones la frontera debe terminar y reinspeccionar el TLS, lo que implica instalar una autoridad de certificación de confianza dentro de la celda. Sin eso, solo son visibles los metadatos: destino, volumen, frecuencia. Los metadatos por sí solos bastan para aplicar una allow list y para atrapar una llamada al host equivocado. Detectar la exfiltración **dentro** de un canal por lo demás permitido requiere inspección de contenido y, por tanto, interceptación. Esta es una concesión deliberada y declarada entre profundidad e intrusión.

---

## 6. Lo que esto puede y no puede demostrar

La honestidad intelectual es aquí una característica, porque el modo de fallo de toda esta categoría es el teatro de seguridad de prometer una "cero fuga" que no se puede garantizar.

**Lo que la frontera puede demostrar.** Desde dentro de la celda observa las peticiones que emite el código bajo prueba y las respuestas que recibe. Por tanto detecta de forma fiable:

- un cliente, SDK o librería que **llama a casa**, contactando con cualquier host distinto de los endpoints documentados del proveedor,
- el **comportamiento fuera de contrato**, redirecciones inesperadas, endpoints no documentados, tamaños de respuesta anómalos, uso de la credencial más allá de su scope documentado,
- la **corrupción diferida**, el rug pull, porque reinspecciona a lo largo del tiempo.

Estos son ataques reales, comunes y de alto impacto. Esto es el producto.

**Lo que la frontera no puede demostrar.** Cuando tu código llama a una API de terceros, lo que ese proveedor hace **en sus propios servidores** es una caja negra. Si el proveedor registra tus datos, los revende o los reenvía internamente, eso ocurre detrás de la fachada remota, fuera de tu red. Tu monitor de egress solo ve que tu código habló con el host esperado, que es precisamente el destino permitido. El mal comportamiento del lado del servidor de una API remota es, por construcción, invisible desde el cliente. Ningún sandbox puede demostrar que el proveedor remoto es honesto con tus datos. Afirmar lo contrario es exactamente el teatro que este diseño existe para evitar.

**Un segundo límite honesto.** El análisis dinámico tiene su propia evasión: el malware sofisticado puede detectar que está siendo observado, que se ejecuta en un sandbox, y permanecer latente durante la duración de la prueba. Ninguna celda es perfecta. La evasión de sandbox es una carrera armamentística, mitigada por la fidelidad del entorno, la temporización aleatoria y la reverificación periódica, pero nunca eliminada del todo.

Enuncia la frontera con claridad: KeySentinel certifica que la **vía de uso**, el programa, SDK, librería o herramienta MCP, y el **comportamiento visible** de la API están limpios y en contrato. No certifica lo que el proveedor remoto hace con tus datos fuera de la vista.

---

## 7. Por qué todavía no hardware dedicado

Una extensión natural de la imagen de la caja cerrada es un dispositivo físico, una máquina dedicada con dos puertos. La respuesta honesta de ingeniería es: no al principio, y no como cimiento.

El concepto entero se demuestra en software: un proxy más una microVM en una máquina corriente, o en la nube. El hardware dedicado se vuelve relevante más tarde, por tres razones que tienen que ver con la escala y la venta, no con que la idea funcione: rendimiento a velocidad de cable con alto volumen, aislamiento físico como argumento de garantía empresarial, y evidencia de manipulación. Invertir en hardware antes de que el software demuestre la calidad del veredicto es optimización prematura que ralentiza lo único que importa al principio, que es si el juez acierta lo bastante a menudo. La cañería, el proxy en línea y el buffer, ya existe por todas partes en los firewalls, los sistemas de prevención de intrusiones y las pasarelas de prevención de pérdida de datos. El diferenciador es el cerebro, no la caja.

---

## 8. Modelo de amenaza

KeySentinel está diseñado contra un adversario que controla código que se ejecuta **con la credencial** dentro de la celda, y cuyo objetivo es abusar de la autoridad de portador de esa credencial. En concreto:

- una dependencia, SDK o servidor MCP malicioso o comprometido que intenta exfiltrar la credencial o los datos cosechados hacia un host controlado por el atacante,
- un componente benigno que se corrompe tras la adopción, el rug pull,
- un componente que usa la credencial fuera de su scope documentado o contacta con endpoints no documentados.

**No** está diseñado, de forma explícita, para defender contra un proveedor remoto malicioso que abusa de los datos del lado del servidor, contra ataques que nunca atraviesan la vía de egress inspeccionada, ni contra un adversario con una capacidad de escape del sandbox capaz de romper el aislamiento de la celda misma. Eso queda fuera del alcance y debe abordarse con otros controles.

---

## 9. Comparación con los enfoques existentes

| Capacidad | Escáneres estáticos (centrados en el paquete) | Sandboxes dinámicos de paquetes | KeySentinel |
| --- | --- | --- | --- |
| Ejecuta el código | No | Sí | Sí |
| Resiste la ofuscación y la carga dinámica | Débil | Fuerte | Fuerte |
| Modelo de referencia del comportamiento correcto | Ninguno | Conjuntos de reglas | Base de conocimiento de la especificación del proveedor |
| Centrado en la credencial y el servicio | No | No | Sí |
| Reverificación continua para el rug pull | No | Raro | Sí, por diseño |
| Aplicación de allow list de egress | No | A veces | Sí, en línea |
| Veredicto en lenguaje natural e informe de incidente | No | No | Sí, generado por LLM |
| Demuestra la honestidad del lado del servidor remoto | No | No | No, y lo dice |

El sentido de la tabla no es que las herramientas existentes sean malas. Están bien diseñadas para la pregunta que responden. El sentido es que la combinación de ejecución, una referencia documentada, observación continua y un marco centrado en la credencial no está ensamblada en ningún sitio como un único producto, y esa combinación es lo que cierra los cuatro huecos de la sección 3.

---

## 10. De la teoría a un sistema mínimo viable

Una primera construcción creíble no necesita un centro de datos ni silicio a medida. Necesita demostrar que el juez acierta lo bastante a menudo como para que se confíe en él. Una vía pragmática:

1. **Una celda.** Un sandbox de microVM o gVisor con una única vía de egress inspeccionada y sin red directa.
2. **Un proveedor, modelado por completo.** Elige una API ampliamente usada con una especificación OpenAPI limpia, codifica su comportamiento documentado como la primera entrada de la base de conocimiento, y deriva de ella la allow list de egress.
3. **La capa rápida.** Un proxy de egress que aplica la allow list en línea, con el buffer de retener, inspeccionar y liberar.
4. **La capa lenta.** Un modelo que consume el flujo espejado, compara el comportamiento con la especificación, y emite un corte más un informe de incidente legible.
5. **La comprobación recurrente.** Un planificador que vuelve a detonar y reinspecciona los componentes adoptados a intervalos, para atrapar la corrupción diferida.
6. **Medir el veredicto.** La única métrica que importa al principio es la tasa de falsos positivos y falsos negativos del juez frente a un corpus etiquetado de componentes benignos y maliciosos. Todo lo demás, el dispositivo, la base de conocimiento multiproveedor, la UI, se deriva de un juez en el que se pueda confiar.

La oportunidad es real y la ventana es estrecha. Los puntos ciegos descritos aquí son conocidos por los actores establecidos y se están cerrando: el líder de la categoría avanza hacia el análisis dinámico, y los primeros escáneres de MCP se lanzaron en 2026. La posición defendible es la intersección que sigue abierta: ejecución dinámica, la especificación del proveedor como verdad de referencia, reverificación continua, y un foco en la superficie más nueva y menos cubierta, las herramientas de MCP y de agentes de IA.

---

## 11. Referencias

Estas fuentes públicas respaldan las afirmaciones factuales anteriores. Las cifras estaban vigentes en el momento de la redacción, a mediados de 2026.

- Socket, ronda de financiación Serie C y valoración de mil millones de dólares por la defensa de la cadena de suministro (2026).
- Sonatype, State of the Software Supply Chain 2026, volumen de malware de código abierto.
- Unit 42, Palo Alto Networks, el panorama de amenazas de npm.
- OpenSSF, análisis de paquetes, detonación dinámica en un sandbox gVisor.
- Cisco, MCP Scanner de código abierto para la cadena de suministro de agentes de IA.
- Elastic Security Labs, vectores de ataque de las herramientas MCP y recomendaciones de defensa.
- IBM, Cost of a Data Breach 2025.
- Encuesta comunitaria OWASP Top 10 2025.

---

*KeySentinel es un concepto y una arquitectura de referencia publicados para el debate. Describe lo que un sistema de este tipo puede y no puede demostrar, por diseño.*
