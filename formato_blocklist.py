#!/usr/bin/env python3
"""Porta blocklist_xl.json nel formato letto da secupd (format 1) e verifica i JSON come il router.

Uso:
  python3 formato_blocklist.py converti FONTE.json USCITA.json
      FONTE in format 1: verificata e copiata com'è.
      FONTE in format 2: convertita in format 1 a blocchi.
      Qualsiasi altra cosa (formato sconosciuto, file troncato, conteggi sbagliati): errore,
      USCITA non viene toccato (resta quello vecchio del repo).
  python3 formato_blocklist.py verifica --blocchi blocklist_xl.json
  python3 formato_blocklist.py verifica wifx.json geoip.json
      Simula la lettura di secupd e confronta il totale con "entries". Errore se non torna.

Format 1 (secupd v7.2):
  {"#":{"format":1,"entries":N,"generated":T},"<o1>":{"<o2>":{"<resto>":1,...},...},...}
  indirizzo = o1.o2.resto (es. "1":{"0":{"164.165":1}} = 1.0.164.165).
  blocklist_xl.json: blocchi da 32768 byte, ognuno un JSON completo riempito di spazi; secupd
  deserializza ogni blocco e fonde a 2 livelli (bl->o1->o2 = gruppo), quindi un gruppo o1/o2
  ripetuto in due blocchi SOVRASCRIVE il precedente: ogni gruppo deve stare in un blocco solo.
Format 2 (fonte GitLab dal 03/12/2026): un ottetto per livello,
  "1":{"10":{"16":{"0/20":1}}} = 1.10.16.0/20; i gruppi possono essere spezzati tra blocchi.

Gruppi /16 più grandi di un blocco (es. 34.76/16 e 34.77/16, ~180 KB): il gruppo o1/o2 tiene
quanto ci sta (chiavi "o3.o4"), il resto va in sottogruppi con chiave o2 = "o2.o3" e resto = o4
(es. "34":{"76.5":{"7":1}} = 34.76.5.7). secupd li aggiunge giusti; nel confronto col giorno
prima non li riconosce, quindi ogni notte li toglie e li rimette (churn, nessun buco a regime).
"""
import ipaddress
import json
import os
import sys

BLOCCO = 32768
SEP = (",", ":")
MARGINE = 256  # spazio lasciato per testa e chiave o1 quando un gruppo grande viene diviso


def errore(msg):
    print(f"::error::{msg}")
    sys.exit(1)


def js(x):
    return json.dumps(x, separators=SEP, ensure_ascii=False)


def num(k):
    """Ordine numerico delle chiavi ("10" dopo "9"; "0/20" ordinato per 0)."""
    return tuple(int(p) if p.isdigit() else 0 for p in k.replace("/", ".").split("."))


def blocchi_di(dati):
    try:
        return [json.loads(dati[i:i + BLOCCO].decode("utf-8")) for i in range(0, len(dati), BLOCCO)]
    except (ValueError, UnicodeDecodeError) as e:
        errore(f"JSON non valido a blocchi da {BLOCCO} byte: {e}")


def testa_di(blocchi):
    teste = [b["#"] for b in blocchi if isinstance(b, dict) and "#" in b]
    if len(teste) != 1 or not isinstance(teste[0], dict):
        errore(f"intestazione '#' assente o ripetuta ({len(teste)})")
    return teste[0]


# ---------- simulazione di secupd ----------

def simula_router(dati, a_blocchi):
    """Come secupd: ritorna (totale, entries attese, generated, albero fuso)."""
    if a_blocchi:
        bl, attese, gen = {}, -1, 0
        for blocco in blocchi_di(dati):
            for o1, g in blocco.items():
                if o1 == "#":
                    attese, gen = g.get("entries"), g.get("generated")
                elif o1 not in bl:
                    bl[o1] = g
                else:
                    for o2, rs in g.items():
                        bl[o1][o2] = rs  # sovrascrive, come :set ($b1->$o2) $rs
    else:
        bl = json.loads(dati.decode("utf-8"))  # wifx/geoip: blocchi concatenati, un solo JSON
        testa = bl.pop("#", {})
        attese, gen = testa.get("entries"), testa.get("generated")
    totale = sum(len(rs) for g in bl.values() for rs in g.values())
    return totale, attese, gen, bl


def indirizzi(bl):
    return {f"{o1}.{o2}.{r}" for o1, g in bl.items() for o2, rs in g.items() for r in rs}


def verifica(path, a_blocchi):
    dati = open(path, "rb").read()
    if a_blocchi:
        testa = testa_di(blocchi_di(dati))
    else:
        testa = json.loads(dati.decode("utf-8")).get("#", {})
    if testa.get("format") != 1:
        errore(f"{path}: format {testa.get('format')!r}, secupd legge solo format 1")
    totale, attese, gen, bl = simula_router(dati, a_blocchi)
    if not totale or totale != attese:
        errore(f"{path}: simulazione router {totale}/{attese} (secupd darebbe FAIL)")
    if not isinstance(gen, int) or gen <= 0:
        errore(f"{path}: 'generated' mancante")
    for o1, g in bl.items():
        for o2, rs in g.items():
            if not isinstance(rs, dict):
                errore(f"{path}: gruppo {o1}.{o2} non è un oggetto")
            for r, v in rs.items():
                a = f"{o1}.{o2}.{r}"
                try:
                    rete = ipaddress.ip_network(a, strict=False)
                except ValueError:
                    errore(f"{path}: indirizzo non valido {a}")
                if v != 1 or rete.version != 4 or a.split("/")[0].count(".") != 3:
                    errore(f"{path}: voce non valida {a}={v!r}")
    print(f"{path}: OK simulazione router {totale}/{attese}")
    return bl


# ---------- conversione format 2 -> format 1 ----------

def foglie_format2(blocchi):
    """Fonde i blocchi format 2 a tutti i livelli; ritorna {(o1,o2): {o3: set(o4)}}."""
    gruppi = {}
    for b in blocchi:
        for o1, l2 in b.items():
            if o1 == "#":
                continue
            for o2, l3 in l2.items():
                for o3, l4 in l3.items():
                    if not isinstance(l4, dict):
                        errore(f"format 2: livello inatteso in {o1}.{o2}.{o3}")
                    for o4, v in l4.items():
                        if v != 1 or isinstance(v, dict):
                            errore(f"format 2: foglia inattesa {o1}.{o2}.{o3}.{o4}")
                        gruppi.setdefault((o1, o2), {}).setdefault(o3, set()).add(o4)
    return gruppi


def unita_da_gruppi(gruppi):
    """Unità indivisibili (o1, chiave_o2, {resto:1}); i gruppi troppo grandi vengono divisi."""
    limite = BLOCCO - MARGINE
    for o1, o2 in sorted(gruppi, key=lambda k: (num(k[0]), num(k[1]))):
        per_o3 = gruppi[(o1, o2)]
        o3s = sorted(per_o3, key=num)
        intero = {f"{o3}.{o4}": 1 for o3 in o3s for o4 in sorted(per_o3[o3], key=num)}
        if len(js({o1: {o2: intero}})) <= limite:
            yield o1, o2, intero
            continue
        principale, resto = {}, []
        for o3 in o3s:
            parte = {f"{o3}.{o4}": 1 for o4 in sorted(per_o3[o3], key=num)}
            if not resto and len(js({o1: {o2: {**principale, **parte}}})) <= limite:
                principale.update(parte)
            else:
                resto.append(o3)
        print(f"gruppo {o1}.{o2} ({len(intero)} voci, {len(js(intero))} byte) diviso: "
              f"{len(principale)} voci in {o1}.{o2}, {len(intero) - len(principale)} in {len(resto)} sottogruppi {o2}.<o3>")
        if principale:
            yield o1, o2, principale
        for o3 in resto:
            yield o1, f"{o2}.{o3}", {o4: 1 for o4 in sorted(per_o3[o3], key=num)}


def impacca(testa, unita):
    """Riempie blocchi da BLOCCO byte senza mai spezzare un'unità; ritorna i byte del file."""
    # dimensione esatta calcolata a pezzi: {"#":{..},"o1":{"o2":{..},"o2":{..}},"o1":{..}}
    blocchi, cur = [], {"#": testa}
    dim = len(js(cur))
    for o1, o2, rs in unita:
        voce = len(js(o2)) + 1 + len(js(rs))
        if o1 in cur:
            piu = 1 + voce  # ",\"o2\":{..}" dentro l'oggetto o1 già presente
        else:
            piu = (1 if cur else 0) + len(js(o1)) + 1 + 2 + voce  # ",\"o1\":{...}"
        if dim + piu > BLOCCO:
            blocchi.append(cur)
            cur = {}
            dim = 2
            piu = len(js(o1)) + 1 + 2 + voce
            if dim + piu > BLOCCO:
                errore(f"unità {o1}.{o2} più grande di un blocco")
        cur.setdefault(o1, {})[o2] = rs
        dim += piu
    blocchi.append(cur)
    out = []
    for n, b in enumerate(blocchi):
        s = js(b).encode("utf-8")
        if len(s) > BLOCCO:
            errore(f"blocco {n} oltre {BLOCCO} byte")
        out.append(s.ljust(BLOCCO, b" ") if n < len(blocchi) - 1 else s)
    return b"".join(out)


def converti(fonte, uscita):
    dati = open(fonte, "rb").read()
    if not dati.strip():
        errore(f"{fonte}: file vuoto")
    blocchi = blocchi_di(dati)
    testa = testa_di(blocchi)
    fmt = testa.get("format")
    if fmt == 1:
        print(f"{fonte}: format 1, lasciato com'è")
        nuovo = dati
        verifica_bytes(nuovo, None)
    elif fmt == 2:
        gruppi = foglie_format2(blocchi)
        attesi = {f"{o1}.{o2}.{o3}.{o4}" for (o1, o2), l3 in gruppi.items() for o3, s in l3.items() for o4 in s}
        if len(attesi) != testa.get("entries"):
            errore(f"{fonte}: format 2 con {len(attesi)} voci ma entries {testa.get('entries')} (file troncato?)")
        nuova_testa = {"format": 1, "entries": len(attesi), "generated": testa.get("generated")}
        nuovo = impacca(nuova_testa, unita_da_gruppi(gruppi))
        verifica_bytes(nuovo, attesi)
        print(f"{fonte}: format 2 convertito in format 1, {len(attesi)} voci, "
              f"{(len(nuovo) + BLOCCO - 1) // BLOCCO} blocchi")
    else:
        errore(f"{fonte}: formato sconosciuto {fmt!r}: non pubblico niente")
    tmp = uscita + ".tmp"
    with open(tmp, "wb") as f:
        f.write(nuovo)
    os.replace(tmp, uscita)


def verifica_bytes(dati, attesi):
    totale, entries, gen, bl = simula_router(dati, True)
    if not totale or totale != entries:
        errore(f"conversione: simulazione router {totale}/{entries}")
    if attesi is not None and indirizzi(bl) != attesi:
        errore("conversione: gli indirizzi ricostruiti non coincidono con la fonte")


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "converti":
        converti(a[1], a[2])
    elif len(a) >= 2 and a[0] == "verifica":
        blocchi = "--blocchi" in a
        for p in [x for x in a[1:] if x != "--blocchi"]:
            verifica(p, blocchi)
    else:
        sys.exit(__doc__)
