"""Build a private, validated XMLTV export. No credentials in source or logs."""
import argparse
import copy
import getpass
import gzip
import html
import io
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

TARGETS = """24Kitchen.pt AMC.pt AXN.pt AXNMovies.pt AXNWhite.pt CMTV.pt
CNNPortugal.pt Canal11.pt CanalHollywood.pt DiscoveryChannel.pt Historia.pt
MTV.pt RTPAfrica.pt RTPMadeira.pt RTPMemoria.pt SICCaras.pt SICMulher.pt
SICRadical.pt SportTV1.pt SportTV2.pt SportTV4.pt SportTV6.pt SportTVPlus.pt
SportingTV.pt Syfy.pt TLC.pt TVCineAction.pt TVCineEdition.pt TVCineEmotion.pt
TVCineTop.pt TVIFiccao.pt""".split()
PRIORITY = {"AMC.pt", "AXNMovies.pt", "CanalHollywood.pt", "TVCineAction.pt",
            "TVCineEdition.pt", "TVCineEmotion.pt", "TVCineTop.pt"}
NOS = "NosStudios.pt"
NOS_SOURCE = "NOS.Studios.HD.pt"
EXTERNAL = "https://epgshare01.online/epgshare01/epg_ripper_PT1.xml.gz"
DOMAINS = set("""www.themoviedb.org stbxlogos.nyc3.digitaloceanspaces.com
stbxlogos.nyc3.cdn.digitaloceanspaces.com image.tmdb.org iptv-epg.org
mage.stream.nos.pt googleplusimages.com www.fontedecanais.tv st1.p2elite.com
chinaipz.com i.pinimg.com i.imgur.com""".split())
URL = re.compile(r'https?://[^\s<>"\']+', re.I)
SENSITIVE = re.compile(r'username|password|token|api[._-]?key|access[._-]?key|authorization', re.I)

class Stop(Exception):
    pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, limit):
    if urlsplit(url).scheme != "https":
        raise Stop("Conexao sem HTTPS bloqueada.")
    # No redirects: never forward a credential-bearing URL to a different host.
    with build_opener(NoRedirect()).open(Request(url, headers={"User-Agent": "EPG-Update/1.0"}), timeout=60) as response:
        if response.status != 200:
            raise Stop("Resposta HTTP inesperada.")
        data = response.read(limit + 1)
    if not data or len(data) > limit:
        raise Stop("Download vazio ou acima do limite.")
    return data


def xml(data):
    root = ET.fromstring(data)
    if root.tag != "tv":
        raise Stop("Estrutura XMLTV invalida.")
    return root


def groups_from_m3u(data):
    lines = data.decode("utf-8-sig").splitlines()
    if not lines or not lines[0].strip().startswith("#EXTM3U"):
        raise Stop("Estrutura M3U invalida.")
    portugal = Counter()
    outside = set()
    for line in lines:
        if not line.startswith("#EXTINF:"):
            continue
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', line))
        cid = attrs.get("tvg-id", "").strip()
        group = attrs.get("group-title", "").strip()
        if not cid:
            continue
        if group.casefold() == "portugal":
            portugal[cid] += 1
        else:
            outside.add(cid.casefold())
    if not portugal:
        raise Stop("Pasta PORTUGAL sem identificadores.")
    return portugal, outside


def future_programmes(items):
    now = datetime.now(timezone.utc)
    for p in items:
        try:
            if datetime.strptime(p.get("stop", ""), "%Y%m%d%H%M%S %z") > now:
                return True
        except ValueError:
            continue
    return False


def add_copies(items, target, added):
    for p in items:
        new = copy.deepcopy(p)
        new.set("channel", target)
        new.tail = "\n"
        added.append(new)


def audit(data, root, user, password, server, nos_urls):
    values = [data.decode("utf-8-sig")]
    for el in root.iter():
        values.extend(el.attrib.values())
        values.extend([el.text or "", el.tail or ""])
    text = "\n".join(values)
    for _ in range(2):
        text = html.unescape(unquote(text))
    text = text.casefold()
    known = {user, password, urlsplit(server).hostname or "",
             os.environ.get("ELITE_LEGACY_HOST", "").strip()}
    if any(s and s.casefold() in text for s in known):
        raise Stop("Auditoria: credencial ou dominio privado encontrado.")
    for el in root.iter():
        fields = list(el.attrib.items()) + [("texto", el.text or ""), ("cauda", el.tail or "")]
        for key, value in fields:
            if SENSITIVE.search(key + " " + value):
                raise Stop("Auditoria: campo potencialmente sensivel.")
            for url in URL.findall(value):
                parsed = urlsplit(url)
                if parsed.hostname not in DOMAINS:
                    raise Stop("Auditoria: dominio de URL nao reconhecido.")
                if parsed.username is not None or parsed.password is not None:
                    raise Stop("Auditoria: URL com credenciais embutidas.")
                if parsed.query:
                    if (parsed.hostname != "mage.stream.nos.pt" or url not in nos_urls
                            or el.tag != "icon" or key != "src"):
                        raise Stop("Auditoria: URL parametrizada nao autorizada.")
                    pairs = parse_qsl(parsed.query, keep_blank_values=True)
                    if Counter(k for k, v in pairs) != Counter(["client_id", "profile", "sourceUri"]):
                        raise Stop("Auditoria: parametros NOS inesperados.")
                    for k, v in pairs:
                        if k == "sourceUri":
                            nested = urlsplit(v)
                            if nested.query or nested.username is not None or nested.password is not None:
                                raise Stop("Auditoria: SourceUri potencialmente sensivel.")
    # This is a conservative check of known credentials and URL patterns, not a
    # guarantee that every possible personal identifier has been detected.


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local-dir", type=Path, help="Use downloaded local test files")
    parser.add_argument("--output-dir", type=Path, default=Path("saida"))
    parser.add_argument("--previous", type=Path, help="Optional previously validated XML for NOS fallback")
    args = parser.parse_args()
    server = os.environ.get("ELITE_SERVER", "").strip().rstrip("/")
    user = os.environ.get("ELITE_USERNAME", "")
    password = os.environ.get("ELITE_PASSWORD", "")
    if args.local_dir:
        server = server or input("Endereco HTTPS do servidor: ").strip().rstrip("/")
        user = user or input("Usuario da assinatura: ")
        password = password or getpass.getpass("Senha da assinatura: ")
    if not all([server, user, password]):
        raise Stop("Configuracao de credenciais incompleta.")
    parsed_server = urlsplit(server)
    if (parsed_server.scheme != "https" or not parsed_server.hostname or
            parsed_server.username is not None or parsed_server.password is not None or
            parsed_server.query or parsed_server.fragment or parsed_server.path):
        raise Stop("Endereco HTTPS do servidor invalido.")
    if args.local_dir:
        raw = (args.local_dir / "epg-https.xml").read_bytes()
        playlist = (args.local_dir / "lista-https.m3u").read_bytes()
    else:
        query = urlencode({"username": user, "password": password})
        print("Baixando XMLTV e M3U por HTTPS...", flush=True)
        raw = fetch(server + "/xmltv.php?" + query, 100 * 1024**2)
        playlist = fetch(server + "/get.php?" + query + "&type=m3u_plus&output=ts", 250 * 1024**2)
    root = xml(raw)
    portugal, outside = groups_from_m3u(playlist)
    channels = Counter(ch.get("id") for ch in root.findall("channel"))
    programmes = defaultdict(list)
    for p in root.findall("programme"):
        programmes[p.get("channel")].append(p)
    if not channels or not programmes:
        raise Stop("XMLTV sem canais ou sem programacao.")
    before = Counter({k: len(v) for k, v in programmes.items()})
    added = []
    corrected = Counter()
    skipped = []
    nos_urls = set()

    def safe(target):
        return (portugal[target] == 1 and channels[target] == 1
                and target.casefold() not in outside
                and sum(n for cid, n in portugal.items() if cid.casefold() == target.casefold()) == 1
                and sum(n for cid, n in channels.items() if cid and cid.casefold() == target.casefold()) == 1)

    for target in TARGETS:
        if programmes.get(target):
            continue
        matches = [cid for cid in programmes if cid and cid.casefold() == target.casefold()]
        if not safe(target) or len(matches) != 1 or channels[matches[0]] != 0:
            skipped.append(target)
            continue
        source = matches[0]
        add_copies(programmes[source], target, added)
        corrected[target] = len(programmes[source])
    if any(not before.get(cid) and not corrected.get(cid) for cid in PRIORITY):
        raise Stop("Um ou mais dos sete canais prioritarios ficaram sem programacao.")

    nos_status = "Ja presente no EPG original"
    if not programmes.get(NOS):
        nos_status = "Nao incorporado por conflito de identificadores"
        if safe(NOS):
            matches = [cid for cid in programmes if cid and cid.casefold() == NOS.casefold()]
            items = []
            if len(matches) == 1 and channels[matches[0]] == 0:
                items = programmes[matches[0]]
                nos_status = "Fonte original (alias)"
            elif not matches:
                try:
                    compressed = ((args.local_dir / "epg-portugal.xml.gz").read_bytes()
                                  if args.local_dir else fetch(EXTERNAL, 25 * 1024**2))
                    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as f:
                        uncompressed = f.read(100 * 1024**2 + 1)
                    if len(uncompressed) > 100 * 1024**2:
                        raise Stop("Fonte externa acima do limite.")
                    ext = xml(uncompressed)
                    items = [p for p in ext.findall("programme") if p.get("channel") == NOS_SOURCE]
                    if not future_programmes(items):
                        raise Stop("Fonte externa sem programacao futura.")
                    nos_status = "Fonte externa atualizada"
                except Exception:
                    items = []
                    nos_status = "Fonte externa indisponivel; sem NOS nesta atualizacao"
                    if args.previous and args.previous.is_file():
                        try:
                            old = xml(args.previous.read_bytes())
                            candidates = [p for p in old.findall("programme") if p.get("channel") == NOS]
                            if future_programmes(candidates):
                                items = candidates
                                nos_status = "Ultima programacao valida (arquivo anterior)"
                        except Exception:
                            pass
            if items:
                add_copies(items, NOS, added)
                corrected[NOS] = len(items)
                nos_urls = {el.get("src", "") for p in items for el in p.iter("icon")}
    position = raw.rfind(b"</tv>")
    if position == -1:
        raise Stop("Fechamento XMLTV nao encontrado.")
    extra = b"\n" + b"".join(ET.tostring(p, encoding="us-ascii", xml_declaration=False) for p in added) if added else b""
    result = raw[:position] + extra + raw[position:]
    verified = xml(result)
    after = Counter(p.get("channel") for p in verified.findall("programme"))
    if after != before + corrected or result[:position] + result[position + len(extra):] != raw:
        raise Stop("Falha na preservacao do EPG original.")
    audit(result, verified, user, password, server, nos_urls)
    # Output only after all checks pass. The workflow must stop on a nonzero exit.
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output_dir) as tmp:
        tmp = Path(tmp)
        (tmp / "epg.xml").write_bytes(result)
        (tmp / "epg.xml.gz").write_bytes(gzip.compress(result, mtime=0))
        for name in ("epg.xml", "epg.xml.gz"):
            os.replace(tmp / name, args.output_dir / name)
    print(f"Canais corrigidos: {len(corrected)}")
    print(f"Programas originais: {sum(before.values())}")
    print(f"Programas adicionados: {sum(corrected.values())}")
    print(f"Programas finais: {sum(after.values())}")
    print(f"NOS Studios: {nos_status}")
    print(f"Programas NOS adicionados: {corrected[NOS]}")
    print(f"Identificadores ignorados por seguranca ou ausencia: {len(skipped)}")
    print("Integridade dos registros originais: OK")
    print("Auditoria de credenciais e URLs: OK")
    print("Arquivos XML e XML.GZ gerados. Nenhuma publicacao realizada.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        print("ERRO: " + str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # Never print URLs, raw data or exception messages that may include secrets.
        print("ERRO: falha de processamento (" + type(exc).__name__ + ").", file=sys.stderr)
        sys.exit(1)
