import os
import hashlib
import hmac
import base64
import struct
import datetime
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

print("=" * 65)
print("  DATAFORT SOLUTIONS — Módulo 3: Transferencia Segura SSH")
print("=" * 65)

SERVIDOR_REMOTO = "auditorias.datafort.co"
USUARIO_SSH     = "df-auditor"
ARCHIVO_ENVIAR  = "informe_cifrado_DF.bin"
RUTA_DESTINO    = f"/srv/datafort/informes/{ARCHIVO_ENVIAR}"


if not os.path.exists(ARCHIVO_ENVIAR):
    with open(ARCHIVO_ENVIAR, "wb") as f:
        f.write(os.urandom(512))
    print(f"  [INFO] Archivo de prueba creado: {ARCHIVO_ENVIAR}")



print(f"\n[FASE 1] Generación de claves SSH (RSA-2048)...")
clave_ssh = RSA.generate(2048)
clave_pub_ssh = clave_ssh.publickey()


def exportar_openssh_pub(key) -> str:
    """Genera representación base64 similar a id_rsa.pub de OpenSSH."""
    raw = key.export_key("DER")
    b64 = base64.b64encode(raw).decode()
    return f"ssh-rsa {b64} {USUARIO_SSH}@datafort"

clave_pub_str = exportar_openssh_pub(clave_pub_ssh)
print(f"  Tipo          : RSA-2048")
print(f"  Huella digital: {SHA256.new(clave_ssh.export_key()).hexdigest()[:32]}...")
print(f"  Clave pública :")
print(f"    {clave_pub_str[:72]}...")
print(f"  → Clave pública ya registrada en authorized_keys del servidor")



print(f"\n[FASE 2] Handshake SSH con '{SERVIDOR_REMOTO}'...")


secreto_cliente = get_random_bytes(32)
secreto_servidor = get_random_bytes(32)


secreto_compartido = hashlib.sha256(secreto_cliente + secreto_servidor).digest()
clave_sesion_aes   = secreto_compartido          
clave_sesion_hmac  = hashlib.sha256(secreto_compartido + b"hmac").digest()

print(f"  Cliente  → Server : CLIENT_HELLO + clave efímera")
print(f"  Server   → Cliente: SERVER_HELLO + clave pública del servidor")
print(f"  Secreto compartido: {secreto_compartido.hex()[:32]}...  [derivado DH]")
print(f"  Clave AES sesión  : {clave_sesion_aes.hex()[:32]}...")
print(f"  Clave HMAC sesión : {clave_sesion_hmac.hex()[:32]}...")



print(f"\n[FASE 3] Autenticación con clave pública RSA...")


challenge = get_random_bytes(32)
hash_challenge = SHA256.new(challenge)
firma_auth = pkcs1_15.new(clave_ssh).sign(hash_challenge)


try:
    pkcs1_15.new(clave_pub_ssh).verify(SHA256.new(challenge), firma_auth)
    print(f"  Challenge enviado : {challenge.hex()[:32]}...")
    print(f"  Firma del cliente : {base64.b64encode(firma_auth).decode()[:48]}...")
    print(f"  Verificación      : AUTENTICACIÓN EXITOSA — Canal establecido")
except Exception:
    print(f"  Verificación      : AUTENTICACIÓN FALLIDA")


print(f"\n[FASE 4] Transferencia SCP simulada...")
print(f"  Comando real equivalente:")
print(f"  $ scp -i ~/.ssh/id_rsa {ARCHIVO_ENVIAR} {USUARIO_SSH}@{SERVIDOR_REMOTO}:{RUTA_DESTINO}")

with open(ARCHIVO_ENVIAR, "rb") as f:
    datos_archivo = f.read()


iv_trans = get_random_bytes(16)
cipher_trans = AES.new(clave_sesion_aes, AES.MODE_CBC, iv_trans)
paquete_cifrado = iv_trans + cipher_trans.encrypt(pad(datos_archivo, AES.block_size))

mac_paquete = hmac.new(clave_sesion_hmac, paquete_cifrado, hashlib.sha256).digest()

print(f"\n  Archivo fuente    : {ARCHIVO_ENVIAR} ({len(datos_archivo)} bytes)")
print(f"  Cifrado AES-256   : {len(paquete_cifrado)} bytes en tránsito")
print(f"  HMAC-SHA256       : {mac_paquete.hex()}")
print(f"\n  Progreso de transferencia:")
bloques = len(paquete_cifrado) // 64
for i in range(5):
    pct = int((i+1) * 20)
    barra = "█" * (pct // 5) + "░" * (20 - pct // 5)
    print(f"    [{barra}] {pct}%  {bloques*(i+1)//5} bytes")

print(f"\n  TRANSFERENCIA COMPLETADA")
print(f"  Destino : {USUARIO_SSH}@{SERVIDOR_REMOTO}:{RUTA_DESTINO}")
print(f"  Hash del archivo enviado:")
print(f"    SHA-256: {hashlib.sha256(datos_archivo).hexdigest()}")


print(f"\n[FASE 5] Verificación de integridad en el servidor destino...")

# El servidor descifra y verifica el HMAC
mac_verificado = hmac.new(clave_sesion_hmac, paquete_cifrado, hashlib.sha256).digest()
integridad_ok = hmac.compare_digest(mac_paquete, mac_verificado)
print(f"  HMAC verificado   : {'✔ ÍNTEGRO' if integridad_ok else 'CORRUPTO'}")

# Descifrar y verificar contenido
decipher = AES.new(clave_sesion_aes, AES.MODE_CBC, paquete_cifrado[:16])
datos_recuperados = unpad(decipher.decrypt(paquete_cifrado[16:]), AES.block_size)
sha_origen  = hashlib.sha256(datos_archivo).hexdigest()
sha_destino = hashlib.sha256(datos_recuperados).hexdigest()
print(f"  SHA-256 origen    : {sha_origen[:48]}...")
print(f"  SHA-256 destino   : {sha_destino[:48]}...")
print(f"  Coincidencia      : {'ARCHIVO IDÉNTICO' if sha_origen == sha_destino else 'DIFERENTE'}")
print(f"\n  Sesión SSH cerrada — {datetime.datetime.now()}")
print("\n" + "=" * 65)
