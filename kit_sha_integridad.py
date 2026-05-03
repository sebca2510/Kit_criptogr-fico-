import hashlib
import os
import json
import datetime

# ── Crear archivo de prueba (contrato financiero simulado) ────────────────
ARCHIVO_CONTRATO = "contrato_auditoria_DF2026.txt"
ARCHIVO_REGISTRO = "registro_hashes_DF.json"

contenido_contrato = """\
DATAFORT SOLUTIONS — CONTRATO DE AUDITORÍA FINANCIERA
══════════════════════════════════════════════════════

Cliente      : Inversiones Alfa S.A.S.
Auditor      : Johan S. Hernandez Arias | ID: DF-2026-0047
Fecha        : 2026-05-02
Vigencia     : 12 meses

CLÁUSULA 1 — ALCANCE
El auditor se compromete a revisar los estados financieros correspondientes
al período fiscal 2025, incluyendo balance general, estado de resultados
y flujo de caja, con énfasis en las cuentas de mayor riesgo operacional.

CLÁUSULA 2 — CONFIDENCIALIDAD
Toda información suministrada por el cliente se considerará estrictamente
confidencial y no podrá ser divulgada a terceros sin autorización expresa
y por escrito del representante legal de Inversiones Alfa S.A.S.

CLÁUSULA 3 — HONORARIOS
El valor total del contrato asciende a COP $18.500.000, pagaderos en tres
cuotas iguales: al inicio, al mes 4 y al mes 8 de la vigencia.

FIRMA DIGITAL PENDIENTE DE VALIDACIÓN CRIPTOGRÁFICA
"""

with open(ARCHIVO_CONTRATO, "w", encoding="utf-8") as f:
    f.write(contenido_contrato)



def calcular_hashes(ruta: str) -> dict:

    h256 = hashlib.sha256()
    h512 = hashlib.sha512()

    with open(ruta, "rb") as f:
        while chunk := f.read(65536):  
            h256.update(chunk)
            h512.update(chunk)

    return {
        "archivo":    os.path.basename(ruta),
        "tamanio":    os.path.getsize(ruta),
        "timestamp":  str(datetime.datetime.now()),
        "sha256":     h256.hexdigest(),
        "sha512":     h512.hexdigest(),
    }



def guardar_registro(hashes: dict, ruta_registro: str):
    with open(ruta_registro, "w", encoding="utf-8") as f:
        json.dump(hashes, f, indent=2, ensure_ascii=False)

def verificar_integridad(ruta: str, ruta_registro: str) -> dict:
    with open(ruta_registro, "r", encoding="utf-8") as f:
        referencia = json.load(f)

    actuales = calcular_hashes(ruta)

    ok256 = actuales["sha256"] == referencia["sha256"]
    ok512 = actuales["sha512"] == referencia["sha512"]

    return {
        "integro":        ok256 and ok512,
        "sha256_ok":      ok256,
        "sha512_ok":      ok512,
        "hash_actual_256": actuales["sha256"],
        "hash_ref_256":    referencia["sha256"],
    }


print("=" * 65)
print("  DATAFORT SOLUTIONS — Módulo 1: Integridad de Archivos")
print("=" * 65)


print(f"\n[1] Calculando hashes del archivo original...")
hashes_orig = calcular_hashes(ARCHIVO_CONTRATO)
guardar_registro(hashes_orig, ARCHIVO_REGISTRO)

print(f"  Archivo      : {hashes_orig['archivo']}")
print(f"  Tamaño       : {hashes_orig['tamanio']} bytes")
print(f"  Timestamp    : {hashes_orig['timestamp']}")
print(f"\n  SHA-256 :")
print(f"    {hashes_orig['sha256']}")
print(f"\n  SHA-512 :")
print(f"    {hashes_orig['sha512'][:64]}")
print(f"    {hashes_orig['sha512'][64:]}")


print(f"\n[2] Verificación de integridad (archivo sin modificar)...")
resultado = verificar_integridad(ARCHIVO_CONTRATO, ARCHIVO_REGISTRO)
estado = "✔ ÍNTEGRO" if resultado["integro"] else "ALTERADO"
print(f"  SHA-256 : {'COINCIDE' if resultado['sha256_ok'] else 'NO COINCIDE'}")
print(f"  SHA-512 : {'COINCIDE' if resultado['sha512_ok'] else 'NO COINCIDE'}")
print(f"  Estado  : {estado}")

print(f"\n[3] Simulando alteración del contrato...")
with open(ARCHIVO_CONTRATO, "a", encoding="utf-8") as f:
    f.write("\n[MODIFICACIÓN NO AUTORIZADA: valor cambiado a $25.000.000]")

resultado_alt = verificar_integridad(ARCHIVO_CONTRATO, ARCHIVO_REGISTRO)
estado_alt = "ÍNTEGRO" if resultado_alt["integro"] else "ALTERADO — ALERTA DE SEGURIDAD"
print(f"  SHA-256 actual  : {resultado_alt['hash_actual_256'][:48]}...")
print(f"  SHA-256 original: {resultado_alt['hash_ref_256'][:48]}...")
print(f"  Estado          : {estado_alt}")

print("\n" + "=" * 65)
