"""Lectura de logs eBPF de Cilium Tetragon (JSONL) y reglas para decidir si un componente se cargó en memoria.

Un componente cuenta como cargado cuando algún proceso de la app abrió (security_file_open) o ejecutó
(process_exec) un archivo que le pertenece durante la ventana del log.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from app.ingest.parsers import ParseError

# Nombre con que se importa un paquete de PyPI cuando no coincide con el nombre del paquete.
PYPI_IMPORT_NAMES = {
    "pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "python-dateutil": "dateutil",
    "scikit-learn": "sklearn", "opencv-python": "cv2", "pyjwt": "jwt", "pycryptodome": "Crypto",
    "pycryptodomex": "Cryptodome", "python-jose": "jose", "protobuf": "google/protobuf", "setuptools": "setuptools",
    "django-cors-headers": "corsheaders", "djangorestframework": "rest_framework", "python-multipart": "multipart",
    "pyopenssl": "OpenSSL", "attrs": "attr", "msgpack-python": "msgpack", "markupsafe": "markupsafe",
    "typing-extensions": "typing_extensions", "pywin32": "win32", "ruamel.yaml": "ruamel/yaml", "gitpython": "git",
    "sqlalchemy": "sqlalchemy", "django-allauth": "allauth", "python3-openid": "openid",
    "jinja2": "jinja2", "werkzeug": "werkzeug", "flask": "flask",
}
# Bibliotecas de sistema: paquete -> prefijo del archivo .so
OS_LIBS = {
    "libssl3": "libssl.so", "libssl1.1": "libssl.so", "openssl": "libssl.so", "libcrypto3": "libcrypto.so",
    "liblzma5": "liblzma.so", "xz-libs": "liblzma.so", "xz-utils": "liblzma.so", "zlib1g": "libz.so", "zlib": "libz.so",
    "libc6": "libc.so", "glibc": "libc.so", "musl": "ld-musl", "libcurl4": "libcurl.so", "curl": "libcurl.so",
    "libexpat1": "libexpat.so", "expat": "libexpat.so", "libxml2": "libxml2.so", "libsqlite3-0": "libsqlite3.so",
    "libgnutls30": "libgnutls.so", "libpcre2-8-0": "libpcre2-8.so", "libkrb5-3": "libkrb5.so",
}


def match_patterns(ecosystem: str, name: str, version: str, known_paths: list[str]) -> list[str]:
    """Rutas o fragmentos de ruta que delatan que el componente se cargó."""
    pats: list[str] = [p for p in known_paths if p and p.startswith("/")]
    if ecosystem == "npm":
        pats.append(f"/node_modules/{name}/")
        pats += [f"/{p.strip('/')}/" for p in known_paths if p and p.startswith("node_modules/")]
    elif ecosystem == "pypi":
        mod = PYPI_IMPORT_NAMES.get(name.lower(), re.sub(r"[-.]", "_", name.lower()))
        pats += [f"-packages/{mod}/", f"-packages/{mod}.py", f"-packages/{mod}."]
    elif ecosystem == "maven":
        artifact = name.split(":")[-1]
        pats.append(f"/{artifact}-{version}.jar" if version else f"/{artifact}-")
    elif ecosystem in ("deb", "apk", "rpm"):
        lib = OS_LIBS.get(name.lower())
        if not lib:
            base = re.sub(r"[\d.-]+$", "", name.lower())
            lib = base if base.startswith("lib") else f"lib{base}"
            lib += ".so"
        pats.append(f"/{lib}")
    elif ecosystem == "gem":
        pats.append(f"/gems/{name}-{version}/" if version else f"/gems/{name}-")
    return pats


def path_matches(path: str, patterns: list[str]) -> bool:
    return any(p in path for p in patterns)


@dataclass
class PodRef:
    namespace: str
    name: str
    labels: dict
    workload: str | None
    image: str | None


@dataclass
class FileOpenAgg:
    path: str
    first_seen: datetime
    count: int = 0
    pods: set = field(default_factory=set)
    sample_event: dict | None = None


@dataclass
class AppRuntime:
    start: datetime
    end: datetime
    events: int = 0
    pods: set = field(default_factory=set)
    opens: dict = field(default_factory=dict)  # path -> FileOpenAgg


def _ts(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", s)
    if m and m.group(2) and len(m.group(2)) > 7:  # nanosegundos -> microsegundos
        s = m.group(1) + m.group(2)[:7] + m.group(3)
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _pod(proc: dict) -> PodRef | None:
    pod = proc.get("pod")
    if not pod:
        return None
    image = ((pod.get("container") or {}).get("image") or {}).get("name")
    return PodRef(namespace=pod.get("namespace", ""), name=pod.get("name", ""), labels=pod.get("pod_labels") or {},
                  workload=pod.get("workload"), image=image)


def _image_repo(image: str | None) -> str | None:
    if not image:
        return None
    return image.split("@", 1)[0].rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else image.split("@", 1)[0]


class AppResolver:
    """Decide a qué app del inventario pertenece un pod (N-07)."""

    def __init__(self, apps: list) -> None:
        self.apps = apps
        self.cache: dict[tuple, int | None] = {}

    def resolve(self, p: PodRef) -> int | None:
        key = (p.namespace, p.name, p.workload, p.image)
        if key in self.cache:
            return self.cache[key]
        found = None
        label = (p.labels.get("app") or p.labels.get("app.kubernetes.io/name") or "").lower()
        repo = (_image_repo(p.image) or "").lower()
        for a in self.apps:
            names = {a.name.lower(), (a.k8s_workload or "").lower()} - {""}
            if (a.image_repository and repo and repo == a.image_repository.lower().rstrip("/")) or label in names or (
                    p.workload or "").lower() in names:
                found = a.id
                break
        if found is None:
            for a in self.apps:
                prefixes = {a.name.lower(), (a.k8s_workload or "").lower()} - {""}
                if (not a.k8s_namespace or a.k8s_namespace == p.namespace) and any(
                        p.name.lower().startswith(x + "-") for x in prefixes):
                    found = a.id
                    break
        self.cache[key] = found
        return found


@dataclass
class RuntimeParse:
    events: int = 0
    bad_lines: int = 0
    by_app: dict = field(default_factory=dict)  # app_id -> AppRuntime
    unmatched_pods: dict = field(default_factory=dict)  # "ns/pod" -> eventos
    start: datetime | None = None
    end: datetime | None = None


def parse_tetragon(text: str, resolver: AppResolver, max_bad_ratio: float = 0.2) -> RuntimeParse:
    out = RuntimeParse()
    lines = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        lines += 1
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            out.bad_lines += 1
            continue
        kind = next((k for k in ("process_exec", "process_kprobe", "process_exit") if k in ev), None)
        if not kind:
            out.bad_lines += 1
            continue
        body = ev[kind]
        proc = body.get("process") or {}
        t = _ts(ev.get("time")) or _ts(proc.get("start_time"))
        if t is None:
            out.bad_lines += 1
            continue
        out.events += 1
        out.start = min(out.start or t, t)
        out.end = max(out.end or t, t)
        pod = _pod(proc)
        if not pod:
            continue  # evento del nodo, fuera de un pod
        app_id = resolver.resolve(pod)
        if app_id is None:
            k = f"{pod.namespace}/{pod.name}"
            out.unmatched_pods[k] = out.unmatched_pods.get(k, 0) + 1
            continue
        ar = out.by_app.get(app_id)
        if ar is None:
            ar = out.by_app[app_id] = AppRuntime(start=t, end=t)
        ar.events += 1
        ar.start, ar.end = min(ar.start, t), max(ar.end, t)
        ar.pods.add(pod.name)
        path = None
        if kind == "process_kprobe" and body.get("function_name") in ("security_file_open", "security_mmap_file",
                                                                        "sys_openat", "security_bprm_check"):
            for arg in body.get("args") or []:
                if "file_arg" in arg:
                    path = arg["file_arg"].get("path")
                    break
        elif kind == "process_exec":
            path = proc.get("binary")
        if path:
            agg = ar.opens.get(path)
            if agg is None:
                agg = ar.opens[path] = FileOpenAgg(path=path, first_seen=t, sample_event=ev)
            if t < agg.first_seen:
                agg.first_seen, agg.sample_event = t, ev
            agg.count += 1
            agg.pods.add(pod.name)
    if lines == 0 or out.events == 0:
        raise ParseError("El log no tiene eventos de Tetragon (process_exec, process_kprobe o process_exit).")
    if out.bad_lines / lines > max_bad_ratio:
        raise ParseError(f"{out.bad_lines} de {lines} líneas no son eventos de Tetragon válidos.")
    return out
