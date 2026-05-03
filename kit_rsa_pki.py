from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import os
import base64


AUDITOR   = "johan.hernandez"    # Remitente
CLIENTE   = "inversiones.alfa"   # Destinatario

print("=" * 65)
print("  DATAFORT SOLUTIONS — Módulo 2: PKI y Cifrado Asimétrico RSA")
print("=" * 65)


print(f"\n[1] Generando par de claves RSA-2048 para '{CLIENTE}'...")

clave_privada_rsa = RSA.generate(2048)
clave_publica_rsa = clave_privada_rsa.publickey()


pem_privada = clave_privada_rsa.export_key().decode()
pem_publica  = clave_publica_rsa.export_key().decode()


with open(f"clave_privada_{CLIENTE}.pem", "w") as f: f.write(pem_privada)
with open(f"clave_publica_{CLIENTE}.pem",  "w") as f: f.write(pem_publica)

print(f"  Bits de clave  : {clave_privada_rsa.size_in_bits()}")
print(f"  Clave pública  → clave_publica_{CLIENTE}.pem")
print(f"  Clave privada  → clave_privada_{CLIENTE}.pem  [CONFIDENCIAL]")
print(f"\n  Clave pública (PEM):")
for linea in pem_publica.split("\n")[:4]:
    print(f"    {linea}")
print(f"    ...")
print(f"\n[2] Cifrando documento financiero con clave pública de '{CLIENTE}'...")


documento = (
    f"DATAFORT SOLUTIONS\n"
    f"Informe de auditoría — CONFIDENCIAL\n"
    f"Destinatario: {CLIENTE}\n"
    f"Auditor: {AUDITOR}\n\n"
    f"Hallazgo 1: Se detectaron inconsistencias por COP $2.300.000\n"
    f"Hallazgo 2: Provisiones no reconocidas en cuentas 2305 y 2310\n"
    f"Clasificación: RESERVADO — Solo para el representante legal\n"
).encode("utf-8")


clave_aes_sesion = get_random_bytes(32)   # Clave AES efímera
iv_aes = get_random_bytes(16)
cipher_aes = AES.new(clave_aes_sesion, AES.MODE_CBC, iv_aes)
doc_cifrado = cipher_aes.encrypt(pad(documento, AES.block_size))


cipher_rsa = PKCS1_OAEP.new(clave_publica_rsa)
clave_aes_cifrada = cipher_rsa.encrypt(clave_aes_sesion)


paquete_cifrado = clave_aes_cifrada + iv_aes + doc_cifrado

with open("informe_cifrado_DF.bin", "wb") as f:
    f.write(paquete_cifrado)

print(f"  Documento original : {len(documento)} bytes")
print(f"  Clave AES sesión   : {clave_aes_sesion.hex()[:32]}...")
print(f"  Clave AES cifrada  : {base64.b64encode(clave_aes_cifrada).decode()[:48]}...")
print(f"  Paquete cifrado    : informe_cifrado_DF.bin ({len(paquete_cifrado)} bytes)")


print(f"\n[3] Descifrado por '{CLIENTE}' con su clave privada...")


with open("informe_cifrado_DF.bin", "rb") as f:
    paquete = f.read()

clave_aes_enc = paquete[:256]     
iv_recibido   = paquete[256:272]  
doc_enc       = paquete[272:]     


decipher_rsa = PKCS1_OAEP.new(clave_privada_rsa)
clave_aes_rec = decipher_rsa.decrypt(clave_aes_enc)


decipher_aes = AES.new(clave_aes_rec, AES.MODE_CBC, iv_recibido)
doc_recuperado = unpad(decipher_aes.decrypt(doc_enc), AES.block_size)

print(f"  Documento descifrado:")
for linea in doc_recuperado.decode("utf-8").split("\n"):
    print(f"    {linea}")

ok = doc_recuperado == documento
print(f"\n  Verificación: {'✔ DESCIFRADO EXITOSO' if ok else '✘ ERROR'}")
print("\n" + "=" * 65)
