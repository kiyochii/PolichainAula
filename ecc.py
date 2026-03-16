import hashlib
import base64

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


def gerar_chave_de_string(texto):
    contador = 0
    while True:
        digest = hashlib.sha256(f"{texto}|{contador}".encode()).digest()
        valor = int.from_bytes(digest, "big")
        try:
            return ec.derive_private_key(valor, ec.SECP256R1())
        except ValueError:
            contador += 1


def salvar_chave_privada(private_key, caminho):
    dados = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(caminho, "wb") as f:
        f.write(dados)


def salvar_chave_publica(public_key, caminho):
    dados = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(caminho, "wb") as f:
        f.write(dados)


def carregar_chave_privada(caminho):
    with open(caminho, "rb") as f:
        dados = f.read()
    return serialization.load_pem_private_key(dados, password=None)


def carregar_chave_publica(caminho):
    with open(caminho, "rb") as f:
        dados = f.read()
    return serialization.load_pem_public_key(dados)


def assinar_mensagem(private_key, mensagem):
    assinatura = private_key.sign(
        mensagem.encode("utf-8"),
        ec.ECDSA(hashes.SHA256())
    )
    return assinatura


def verificar_assinatura(public_key, mensagem, assinatura):
    try:
        public_key.verify(
            assinatura,
            mensagem.encode("utf-8"),
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except InvalidSignature:
        return False


def menu():
    print("1 - Gerar par de chaves a partir de string")
    print("2 - Carregar chave privada")
    print("3 - Carregar chave pública")
    print("4 - Assinar mensagem")
    print("5 - Verificar assinatura")
    print("6 - Sair")


def main():
    private_key = None
    public_key = None
    ultima_assinatura = None

    while True:
        menu()
        opcao = input("Escolha uma opção: ").strip()

        if opcao == "1":
            texto = input("Digite a string base para gerar as chaves: ")
            private_key = gerar_chave_de_string(texto)
            public_key = private_key.public_key()

            salvar = input("Deseja salvar as chaves em arquivo? (s/n): ").strip().lower()
            if (salvar == "s") :
                arq_priv = input("Nome do arquivo da chave privada [privada.pem]: ").strip()
                arq_pub = input("Nome do arquivo da chave pública [publica.pem]: ").strip()

                if arq_priv == "":
                    arq_priv = "privada.pem"
                if arq_pub == "":
                    arq_pub = "publica.pem"

                salvar_chave_privada(private_key, arq_priv)
                salvar_chave_publica(public_key, arq_pub)
                print("Chaves salvas com sucesso.")

            print("Par de chaves gerado e carregado na memória.")

        elif opcao == "2":
            caminho = input("Digite o caminho da chave privada PEM: ").strip()
            try:
                private_key = carregar_chave_privada(caminho)
                print("Chave privada carregada com sucesso.")
            except Exception as e:
                print("Erro ao carregar chave privada:", e)

        elif opcao == "3":
            caminho = input("Digite o caminho da chave pública PEM: ").strip()
            try:
                public_key = carregar_chave_publica(caminho)
                print("Chave pública carregada com sucesso.")
            except Exception as e:
                print("Erro ao carregar chave pública:", e)

        elif opcao == "4":
            if private_key is None:
                print("Nenhuma chave privada carregada.")
                continue

            mensagem = input("Digite a mensagem para assinar: ")
            try:
                assinatura = assinar_mensagem(private_key, mensagem)
                ultima_assinatura = assinatura

                assinatura_b64 = base64.b64encode(assinatura).decode()
                print("\nAssinatura gerada:")
                print(assinatura_b64)

                salvar = input("Deseja salvar a assinatura em arquivo? (s/n): ").strip().lower()
                if salvar == "s":
                    nome = input("Nome do arquivo [assinatura.txt]: ").strip()
                    if nome == "":
                        nome = "assinatura.txt"
                    with open(nome, "w", encoding="utf-8") as f:
                        f.write(assinatura_b64)
                    print("Assinatura salva com sucesso.")
            except Exception as e:
                print("Erro ao assinar:", e)

        elif opcao == "5":
            if public_key is None:
                print("Nenhuma chave pública carregada.")
                continue

            mensagem = input("Digite a mensagem para verificar: ")

            modo = input("Usar última assinatura gerada na memória? (s/n): ").strip().lower()

            try:
                if modo == "s":
                    if ultima_assinatura is None:
                        print("Não existe assinatura em memória.")
                        continue
                    assinatura = ultima_assinatura
                else:
                    origem = input("Ler assinatura de arquivo? (s/n): ").strip().lower()
                    if origem == "s":
                        nome = input("Nome do arquivo da assinatura: ").strip()
                        with open(nome, "r", encoding="utf-8") as f:
                            assinatura_b64 = f.read().strip()
                    else:
                        assinatura_b64 = input("Cole a assinatura em Base64: ").strip()

                    assinatura = base64.b64decode(assinatura_b64)

                ok = verificar_assinatura(public_key, mensagem, assinatura)

                if ok:
                    print("Assinatura válida.")
                else:
                    print("Assinatura inválida.")
            except Exception as e:
                print("Erro ao verificar assinatura:", e)

        elif opcao == "6":
            print("Encerrando.")
            break

        else:
            print("Opção inválida.")


if __name__ == "__main__":
    main()