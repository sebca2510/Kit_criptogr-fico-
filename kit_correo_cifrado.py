
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64
import json
import datetime
import os

REMITENTE    = "johan.hernandez@datafort.co"
DESTINATARIO = "gerencia@inversionesalfa.com.co"

print("=" * 65)
print("  DATAFORT SOLUTIONS — Módulo 4: Cifrado de Correo (S/MIME)")
print("=" * 65)

print(f"\n[1] Configurando claves RSA-2048 de ambas partes...")


if os.path.exists("clave_privada_inversiones.alfa.pem"):
    # Reutilizar claves del módulo 2 si existen
    with open("clave_privada_inversiones.alfa.pem") as f:
        clave_priv_dest = RSA.import_key(f.read())
    clave_pub_dest = clave_priv_dest.publickey()
else:
    clave_priv_dest = RSA.generate(2048)
    clave_pub_dest  = clave_priv_dest.publickey()


clave_priv_rem = RSA.generate(2048)
clave_pub_rem  = clave_priv_rem.publickey()

print(f"  Remitente    : {REMITENTE}")
print(f"    Clave priv : RSA-{clave_priv_rem.size_in_bits()} bits [PRIVADA]")
print(f"    Clave pub  : RSA-{clave_pub_rem.size_in_bits()} bits [PÚBLICA — compartida]")
print(f"  Destinatario : {DESTINATARIO}")
print(f"    Clave pub  : RSA-{clave_pub_dest.size_in_bits()} bits [PÚBLICA — del certificado]")


print(f"\n[2] Componiendo el correo confidencial...")

correo_plano = f"""\
De      : {REMITENTE}
Para    : {DESTINATARIO}
Asunto  : Informe de Auditoría Q1-2026 — CONFIDENCIAL
Fecha   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Tipo    : CIFRADO S/MIME

Estimada gerencia de Inversiones Alfa S.A.S.,

Adjunto el informe preliminar de auditoría correspondiente al primer
trimestre de 2026. Los hallazgos principales son:

  1. Se identificaron COP $2.300.000 en gastos no soportados.
  2. Las provisiones de las cuentas 2305 y 2310 requieren ajuste.
  3. Se recomienda implementar controles adicionales en tesorería.

Este mensaje ha sido cifrado con su clave pública y firmado digitalmente
con la clave privada de DataFort Solutions para garantizar:
  • Confidencialidad: solo usted puede leerlo.
  • Autenticidad: el mensaje proviene de DataFort.
  • Integridad: no ha sido alterado en tránsito.

Atentamente,
Johan Sebastián Hernandez Arias
Auditor Senior — DataFort Solutions
"""

contenido_bytes = correo_plano.encode("utf-8")
print(f"  Longitud del correo : {len(contenido_bytes)} bytes")


with open("correo_plano_DF.txt", "w", encoding="utf-8") as f:
    f.write(correo_plano)
print(f"  Guardado en         : correo_plano_DF.txt")


print(f"\n[3] Firmando el correo con clave privada del remitente...")

hash_correo = SHA256.new(contenido_bytes)
firma_digital = pkcs1_15.new(clave_priv_rem).sign(hash_correo)

print(f"  Hash SHA-256 : {hash_correo.hexdigest()}")
print(f"  Firma (b64)  : {base64.b64encode(firma_digital).decode()[:56]}...")
print(f"  Longitud     : {len(firma_digital)} bytes")

print(f"\n[4] Cifrando con clave pública de '{DESTINATARIO}'...")


clave_aes = get_random_bytes(32)
iv_aes    = get_random_bytes(16)

cipher_aes = AES.new(clave_aes, AES.MODE_CBC, iv_aes)
cuerpo_cifrado = cipher_aes.encrypt(pad(contenido_bytes, AES.block_size))

cipher_rsa = PKCS1_OAEP.new(clave_pub_dest)
clave_aes_cifrada = cipher_rsa.encrypt(clave_aes)

paquete_correo = {
    "version":         "DataFort-SecureMail/1.0",
    "remitente":       REMITENTE,
    "destinatario":    DESTINATARIO,
    "timestamp":       str(datetime.datetime.now()),
    "firma_b64":       base64.b64encode(firma_digital).decode(),
    "clave_pub_rem":   base64.b64encode(clave_pub_rem.export_key()).decode(),
    "clave_aes_enc":   base64.b64encode(clave_aes_cifrada).decode(),
    "iv":              base64.b64encode(iv_aes).decode(),
    "cuerpo_cifrado":  base64.b64encode(cuerpo_cifrado).decode(),
}

with open("correo_cifrado_DF.json", "w", encoding="utf-8") as f:
    json.dump(paquete_correo, f, indent=2, ensure_ascii=False)

print(f"  Archivo generado   : correo_cifrado_DF.json")
print(f"  Clave AES cifrada  : {paquete_correo['clave_aes_enc'][:48]}...")
print(f"  Cuerpo cifrado     : {paquete_correo['cuerpo_cifrado'][:48]}...")


print(f"\n[5] Recepción por '{DESTINATARIO}' — Descifrado y verificación...")


with open("correo_cifrado_DF.json", "r") as f:
    paq = json.load(f)


dec_rsa      = PKCS1_OAEP.new(clave_priv_dest)
clave_aes_r  = dec_rsa.decrypt(base64.b64decode(paq["clave_aes_enc"]))


iv_r         = base64.b64decode(paq["iv"])
cuerpo_enc   = base64.b64decode(paq["cuerpo_cifrado"])
dec_aes      = AES.new(clave_aes_r, AES.MODE_CBC, iv_r)
cuerpo_claro = unpad(dec_aes.decrypt(cuerpo_enc), AES.block_size)


clave_pub_rem_r = RSA.import_key(base64.b64decode(paq["clave_pub_rem"]))
firma_r         = base64.b64decode(paq["firma_b64"])
hash_recibido   = SHA256.new(cuerpo_claro)

try:
    pkcs1_15.new(clave_pub_rem_r).verify(hash_recibido, firma_r)
    firma_ok = True
except:
    firma_ok = False

print(f"\n  Correo descifrado:")
for linea in cuerpo_claro.decode("utf-8").split("\n")[:10]:
    print(f"    {linea}")
print(f"    ...")
print(f"\n  Firma digital : {'VÁLIDA — Mensaje auténtico de DataFort' if firma_ok else 'INVÁLIDA'}")
print(f"  Contenido     : {'ÍNTEGRO' if cuerpo_claro == contenido_bytes else 'ALTERADO'}")
print("\n" + "=" * 65)
