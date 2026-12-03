// Comportamiento general del panel.
(function () {
  "use strict";

  // Selects que envían su formulario al cambiar
  document.querySelectorAll("select[data-auto]").forEach(function (s) {
    s.addEventListener("change", function () { s.form.submit(); });
  });

  // Confirmación antes de acciones sensibles
  document.querySelectorAll("form[data-confirmar]").forEach(function (f) {
    f.addEventListener("submit", function (ev) {
      if (!window.confirm(f.dataset.confirmar)) ev.preventDefault();
    });
  });

  // Imprimir (los manejadores en línea están bloqueados por la política de seguridad)
  document.querySelectorAll("[data-imprimir]").forEach(function (b) {
    b.addEventListener("click", function () { window.print(); });
  });

  // Alternar gráfico / tabla
  document.querySelectorAll("[data-alternar]").forEach(function (b) {
    b.addEventListener("click", function () {
      var tarjeta = b.closest(".tarjeta");
      var grafico = tarjeta.querySelector("[data-vista=grafico]");
      var tabla = tarjeta.querySelector("[data-vista=tabla]");
      var verTabla = tabla.classList.contains("oculto");
      tabla.classList.toggle("oculto", !verTabla);
      grafico.classList.toggle("oculto", verTabla);
      b.textContent = verTabla ? "Ver gráfico" : "Ver tabla";
      b.setAttribute("aria-pressed", verTabla ? "true" : "false");
    });
  });

  // Tablero
  var nodoDatos = document.getElementById("datos-panel");
  if (nodoDatos && window.Graficos) {
    var d = JSON.parse(nodoDatos.textContent);
    var G = window.Graficos;
    var enlaceCorreos = function (params) {
      var q = new URLSearchParams(Object.assign({ periodo: d.periodo }, params));
      if (d.buzon) q.set("buzon", d.buzon);
      return "/correos?" + q.toString();
    };

    var pintar = function () {
      var serie = document.getElementById("g-serie");
      if (serie) {
        G.columnasApiladas(serie, {
          titulo: "Amenazas recibidas por " + d.serie.unidad,
          unidad: d.serie.unidad,
          etiquetas: d.serie.etiquetas,
          series: [
            { nombre: "Phishing", color: "--calor", valores: d.serie.phishing },
            { nombre: "Sospechosos", color: "--serie-gris", valores: d.serie.sospechosos }
          ]
        });
      }
      var barras = [
        ["g-categorias", d.categorias.map(function (c) {
          return { etiqueta: c.etiqueta, valor: c.valor, enlace: enlaceCorreos({ veredicto: "amenazas", categoria: c.clave }) };
        })],
        ["g-objetivos", d.objetivos.map(function (o) {
          return { etiqueta: o.nombre, detalle: o.departamento, valor: o.valor,
                   enlace: enlaceCorreos({ veredicto: "amenazas", destinatario: o.email }) };
        })],
        ["g-departamentos", d.departamentos.map(function (o) {
          return { etiqueta: o.etiqueta, valor: o.valor, enlace: enlaceCorreos({ veredicto: "amenazas", departamento: o.etiqueta }) };
        })],
        ["g-marcas", d.marcas.map(function (o) {
          return { etiqueta: o.etiqueta, valor: o.valor, enlace: enlaceCorreos({ veredicto: "amenazas", marca: o.etiqueta }) };
        })]
      ];
      barras.forEach(function (b) {
        var nodo = document.getElementById(b[0]);
        if (nodo) G.barras(nodo, b[1], { vacio: nodo.dataset.vacio });
      });
    };

    var tablas = function () {
      var t = function (id, cols, filas) { var n = document.getElementById(id); if (n) G.tabla(n, cols, filas); };
      t("t-serie", ["Fecha", "Phishing", "Sospechosos"], d.serie.etiquetas.map(function (e, i) {
        return [e, d.serie.phishing[i], d.serie.sospechosos[i]];
      }).filter(function (f) { return f[1] || f[2]; }));
      t("t-categorias", ["Categoría", "Correos"], d.categorias.map(function (c) { return [c.etiqueta, c.valor]; }));
      t("t-objetivos", ["Persona", "Correos"], d.objetivos.map(function (o) { return [o.nombre + " (" + o.departamento + ")", o.valor]; }));
      t("t-departamentos", ["Área", "Correos"], d.departamentos.map(function (o) { return [o.etiqueta, o.valor]; }));
      t("t-marcas", ["Marca", "Correos"], d.marcas.map(function (o) { return [o.etiqueta, o.valor]; }));
    };

    pintar();
    tablas();
    var espera;
    window.addEventListener("resize", function () { clearTimeout(espera); espera = setTimeout(pintar, 120); });

    // El globo ocupa exactamente lo que queda de pantalla debajo de la cabecera y los indicadores
    var tarjetaGlobo = document.querySelector(".globo-tarjeta");
    var ajustarAlto = function () {
      if (!tarjetaGlobo) return;
      var arriba = tarjetaGlobo.getBoundingClientRect().top + window.scrollY;
      document.documentElement.style.setProperty("--alto-superior", Math.round(arriba + 18) + "px");
    };
    ajustarAlto();
    window.addEventListener("resize", ajustarAlto);

    var lienzo = document.getElementById("globo");
    if (lienzo && window.Globo) {
      window.Globo.crear(lienzo, {
        origenes: d.origen.origenes,
        destino: d.origen.ubicacion,
        alSeleccionar: function (o) { window.location = enlaceCorreos({ veredicto: "amenazas", pais: o.codigo }); }
      });
    }
  }

  // PWA Service Worker
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(function () {});
    });
  }

  // ---------- Protector: Enlaces, QR y Teléfonos (UX Nielsen) ----------
  var formProtector = document.getElementById("form-protector");
  if (formProtector) {
    var inputUrl = document.getElementById("url");
    var inputQr = document.getElementById("archivo_qr");
    var dropzone = document.getElementById("dropzone-qr");
    var previewCaja = document.getElementById("qr-preview");
    var btnSubmit = formProtector.querySelector("button[type=submit]");
    var btnLimpiar = document.getElementById("btn-limpiar");
    var contenedorRecientes = document.getElementById("recientes-chips");

    // 1. Prevención de errores: sanitización de comillas tipográficas
    var limpiarTexto = function (str) {
      if (!str) return "";
      return str.replace(/^[“”«»"']+|[“”«»"']+$/g, "").trim();
    };

    if (inputUrl) {
      inputUrl.addEventListener("blur", function () {
        inputUrl.value = limpiarTexto(inputUrl.value);
      });
    }

    // 2. Control del usuario: Limpiar formulario y atajo tecla Esc
    var limpiarFormulario = function () {
      if (inputUrl) inputUrl.value = "";
      if (inputQr) inputQr.value = "";
      if (previewCaja) previewCaja.classList.add("oculto");
      var seccionResultados = document.querySelectorAll(".resultado-seccion");
      seccionResultados.forEach(function (sec) { sec.classList.add("oculto"); });
      if (inputUrl) inputUrl.focus();
    };

    if (btnLimpiar) {
      btnLimpiar.addEventListener("click", function (e) {
        e.preventDefault();
        limpiarFormulario();
      });
    }

    window.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.activeElement === inputUrl) {
        limpiarFormulario();
      }
    });

    // 3. Vista previa de imagen QR
    var mostrarPreviaImagen = function (file) {
      if (!file || !file.type.startsWith("image/")) return;
      if (file.size > 5 * 1024 * 1024) {
        alert("La imagen seleccionada supera el límite de 5 MB. Por favor, recórtela.");
        return;
      }
      var reader = new FileReader();
      reader.onload = function (e) {
        if (previewCaja) {
          var img = previewCaja.querySelector("img");
          var nombre = previewCaja.querySelector(".qr-nombre-archivo");
          if (img) img.src = e.target.result;
          if (nombre) nombre.textContent = file.name || "Captura pegada";
          previewCaja.classList.remove("oculto");
        }
      };
      reader.readAsDataURL(file);
    };

    if (inputQr) {
      inputQr.addEventListener("change", function () {
        if (inputQr.files && inputQr.files[0]) {
          mostrarPreviaImagen(inputQr.files[0]);
        }
      });
    }

    // 4. Flexibilidad: Arrastrar y Soltar (Drag & Drop)
    if (dropzone) {
      ["dragenter", "dragover"].forEach(function (eventName) {
        dropzone.addEventListener(eventName, function (e) {
          e.preventDefault();
          e.stopPropagation();
          dropzone.classList.add("activo");
        });
      });

      ["dragleave", "drop"].forEach(function (eventName) {
        dropzone.addEventListener(eventName, function (e) {
          e.preventDefault();
          e.stopPropagation();
          dropzone.classList.remove("activo");
        });
      });

      dropzone.addEventListener("drop", function (e) {
        var dt = e.dataTransfer;
        var files = dt.files;
        if (files && files.length > 0) {
          inputQr.files = files;
          mostrarPreviaImagen(files[0]);
        }
      });
    }

    // 5. Flexibilidad: Pegar desde el portapapeles (Ctrl+V) en toda la página
    window.addEventListener("paste", function (e) {
      var clipboardData = e.clipboardData || window.clipboardData;
      if (!clipboardData) return;

      // Si pegó una imagen (screenshot)
      var items = clipboardData.items;
      if (items) {
        for (var i = 0; i < items.length; i++) {
          if (items[i].type.indexOf("image") !== -1) {
            var file = items[i].getAsFile();
            if (file) {
              var dt = new DataTransfer();
              dt.items.add(file);
              inputQr.files = dt.files;
              mostrarPreviaImagen(file);
              return;
            }
          }
        }
      }

      // Si pegó texto y no está enfocado en el input, enfocar y sanitizar
      if (document.activeElement !== inputUrl && clipboardData.getData) {
        var textoPegado = clipboardData.getData("text");
        if (textoPegado && textoPegado.trim()) {
          inputUrl.value = limpiarTexto(textoPegado);
          inputUrl.focus();
          e.preventDefault();
        }
      }
    });

    // 6. Visibilidad de estado: Spinner y desactivar botón durante envío
    formProtector.addEventListener("submit", function (e) {
      var texto = inputUrl ? limpiarTexto(inputUrl.value) : "";
      if (inputUrl) inputUrl.value = texto;

      var tieneArchivo = inputQr && inputQr.files && inputQr.files.length > 0;
      if (!texto && !tieneArchivo) {
        e.preventDefault();
        alert("Por favor, ingrese un enlace, número telefónico o seleccione una imagen con código QR.");
        if (inputUrl) inputUrl.focus();
        return;
      }

      // Guardar en consultas recientes de la sesión (Reconocimiento antes que recuerdo)
      if (texto) {
        guardarReciente(texto);
      }

      if (btnSubmit) {
        btnSubmit.disabled = true;
        btnSubmit.innerHTML = '<span class="spinner-cargando"></span>Inspeccionando amenaza...';
      }
    });

    // 7. Reconocimiento antes que recuerdo: Historial de sesión
    var guardarReciente = function (consulta) {
      try {
        var lista = JSON.parse(sessionStorage.getItem("ms_recientes") || "[]");
        lista = lista.filter(function (item) { return item !== consulta; });
        lista.unshift(consulta);
        if (lista.length > 5) lista = lista.slice(0, 5);
        sessionStorage.setItem("ms_recientes", JSON.stringify(lista));
      } catch (err) {}
    };

    var pintarRecientes = function () {
      if (!contenedorRecientes) return;
      try {
        var lista = JSON.parse(sessionStorage.getItem("ms_recientes") || "[]");
        if (lista.length === 0) {
          var barra = document.getElementById("recientes-barra");
          if (barra) barra.classList.add("oculto");
          return;
        }
        var barra = document.getElementById("recientes-barra");
        if (barra) barra.classList.remove("oculto");
        contenedorRecientes.innerHTML = "";
        lista.forEach(function (item) {
          var chip = document.createElement("button");
          chip.type = "button";
          chip.className = "reciente-chip";
          chip.textContent = item.length > 32 ? item.substring(0, 30) + "…" : item;
          chip.title = item;
          chip.addEventListener("click", function () {
            inputUrl.value = item;
            formProtector.submit();
          });
          contenedorRecientes.appendChild(chip);
        });
      } catch (err) {}
    };

    pintarRecientes();
  }
  // Asistente de consultas: respuesta inmediata (reglas) y, si hay IA local, una redactada por la IA
  document.querySelectorAll("[data-asistente]").forEach(function (caja) {
    var lista = caja.querySelector("[data-mensajes]");
    var form = caja.querySelector("[data-form]");
    var campo = form.querySelector("input");
    var boton = form.querySelector("button");
    var historial = [];
    var sinIa = false;

    var agregar = function (clase, texto, fuente) {
      var div = document.createElement("div");
      div.className = "asis-msg " + clase;
      var p = document.createElement("p");
      p.textContent = texto;
      div.appendChild(p);
      if (fuente) {
        var s = document.createElement("span");
        s.className = "asis-fuente";
        s.textContent = fuente;
        div.appendChild(s);
      }
      lista.appendChild(div);
      lista.scrollTop = lista.scrollHeight;
      return div;
    };

    var modoElegido = function () {
      var marcado = caja.querySelector("[data-modo]:checked");
      return marcado ? marcado.value : "rapido";
    };

    var pedir = function (pregunta, motor, modo) {
      var cuerpo = { pregunta: pregunta, motor: motor, modo: modo || "rapido", historial: historial.slice(-6) };
      if (caja.dataset.correo) cuerpo.correo_id = caja.dataset.correo;
      return fetch(caja.dataset.url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": caja.dataset.csrf },
        body: JSON.stringify(cuerpo)
      }).then(function (r) {
        return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || "Error " + r.status); return d; });
      });
    };

    var preguntar = function (pregunta) {
      pregunta = pregunta.trim();
      if (!pregunta) return;
      agregar("asis-yo", pregunta);
      campo.value = "";
      boton.disabled = true;
      pedir(pregunta, "reglas").then(function (d) {
        agregar("asis-bot", d.respuesta, "Análisis de MailSentry");
        if (sinIa) { historial.push({ rol: "usuario", texto: pregunta }, { rol: "asistente", texto: d.respuesta }); return; }
        var modo = modoElegido();
        var espera = agregar("asis-bot asis-ia asis-pensando", modo === "profundo"
          ? "La IA está analizando a fondo (hasta 15 segundos)"
          : "La IA local está redactando una respuesta");
        return pedir(pregunta, "ia", modo).then(function (ia) {
          espera.remove();
          if (ia.sin_ia) {
            sinIa = true;
            historial.push({ rol: "usuario", texto: pregunta }, { rol: "asistente", texto: d.respuesta });
            return;
          }
          if (ia.a_tiempo === false) {
            agregar("asis-bot asis-ia", ia.aviso, "IA local");
            historial.push({ rol: "usuario", texto: pregunta }, { rol: "asistente", texto: d.respuesta });
            return;
          }
          var nota = ia.fuente === "ia"
            ? (ia.modo === "profundo" ? "Análisis profundo · " : "IA rápida · ") + ia.modelo
            : "Revisado por seguridad";
          if (ia.avisos && ia.avisos.length) nota += " · " + ia.avisos.join(" ");
          agregar("asis-bot asis-ia", ia.respuesta, nota);
          historial.push({ rol: "usuario", texto: pregunta }, { rol: "asistente", texto: ia.respuesta });
        }).catch(function (e) {
          espera.remove();
          agregar("asis-bot asis-ia", e.message, "IA local");
        });
      }).catch(function (e) {
        agregar("asis-bot", "No se pudo responder: " + e.message);
      }).then(function () { boton.disabled = false; campo.focus(); });
    };

    form.addEventListener("submit", function (ev) { ev.preventDefault(); preguntar(campo.value); });
    caja.querySelectorAll("[data-sugerencia]").forEach(function (b) {
      b.addEventListener("click", function () { preguntar(b.textContent); });
    });
  });

  // Instalación de la IA local: barra de progreso mientras Ollama descarga el modelo
  document.querySelectorAll("[data-instalar-ia]").forEach(function (caja) {
    var barra = caja.querySelector("[data-barra]");
    var mensaje = caja.querySelector("[data-mensaje]");
    if (!barra) return;
    var revisar = function () {
      fetch(caja.dataset.progreso, { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (p) {
          if (p.estado === "lista" || p.estado === "error") { window.location.reload(); return; }
          var pct = p.total ? Math.round(100 * p.completado / p.total) : 0;
          barra.style.width = pct + "%";
          mensaje.textContent = "Descargando la IA… " + (p.total
            ? pct + "% (" + (p.completado / 1e9).toFixed(1) + " de " + (p.total / 1e9).toFixed(1) + " GB)"
            : (p.mensaje || ""));
          setTimeout(revisar, 2000);
        })
        .catch(function () { setTimeout(revisar, 5000); });
    };
    revisar();
  });

  // Conectar correo: al escribir el correo se reconoce el proveedor y se muestran solo sus pasos
  document.querySelectorAll("[data-conectar-correo]").forEach(function (caja) {
    var correo = caja.querySelector("[data-correo]");
    var copia = caja.querySelector("[data-correo-copia]");
    var formGraph = caja.querySelector("[data-form-graph]");
    var camposImap = caja.querySelector("[data-campos-imap]");
    var nombre = caja.querySelector("[data-nombre]");
    var pasos = caja.querySelector("[data-pasos]");
    var etiqueta = caja.querySelector("[data-etiqueta]");
    var ayuda = caja.querySelector("[data-ayuda]");
    var clave = caja.querySelector("input[name=clave]");
    var temporizador = null, ultimo = "";
    var valido = /^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

    var mostrar = function (p) {
      nombre.textContent = "Su correo es de " + p.nombre;
      pasos.textContent = "";
      p.pasos.forEach(function (paso) {
        var li = document.createElement("li");
        li.appendChild(document.createTextNode(paso.texto + (paso.enlace ? " " : "")));
        if (paso.enlace && /^https:\/\//.test(paso.enlace)) {
          var a = document.createElement("a");
          a.href = paso.enlace; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "abrir ↗";
          li.appendChild(a);
        }
        pasos.appendChild(li);
      });
      var esGraph = p.tipo === "graph";
      formGraph.hidden = !esGraph;
      camposImap.hidden = esGraph || p.tipo === "no_disponible";
      clave.required = !camposImap.hidden;
      etiqueta.textContent = "2. " + p.etiqueta_clave;
      ayuda.textContent = p.ayuda_clave || "";
    };

    var detectar = function () {
      var valor = correo.value.trim().toLowerCase();
      if (copia) copia.value = valor;
      if (!valido.test(valor) || valor === ultimo) return;
      ultimo = valor;
      nombre.textContent = "Reconociendo su proveedor…";
      fetch(caja.dataset.detectar + "?correo=" + encodeURIComponent(valor), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
        .then(mostrar)
        .catch(function () { nombre.textContent = "No se pudo reconocer el proveedor; puede intentar conectar igual."; });
    };
    correo.addEventListener("input", function () {
      clearTimeout(temporizador);
      temporizador = setTimeout(detectar, 600);
    });
    correo.addEventListener("change", detectar);
    if (correo.value) detectar();

    caja.querySelectorAll("form").forEach(function (f) {
      f.addEventListener("submit", function () {
        if (copia) copia.value = correo.value.trim().toLowerCase();
        var b = f.querySelector("[data-enviar]");
        if (b) { b.disabled = true; b.textContent = "Probando conexión… (hasta 30 segundos)"; }
      });
    });
  });
})();

// Formularios que tardan (revisar archivos): avisa que se está trabajando y evita envíos dobles
document.querySelectorAll('form [data-texto-espera]').forEach((boton) => {
  boton.form.addEventListener('submit', () => {
    boton.disabled = true;
    boton.textContent = boton.dataset.textoEspera;
  });
});
