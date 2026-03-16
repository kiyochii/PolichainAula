import hashlib
import time

def minerar_bloco(dados_transacao, dificuldade):

    print("=" * 60)
    print(f"  ALVO: Encontrar hash começando com {dificuldade} zeros")
    print("=" * 60)
    
    prefixo_alvo = "0" * dificuldade
    nonce = 0
    inicio_tempo = time.time()
    
    while True:
        # Junta os dados da transação com o nonce atual
        texto_base = f"{dados_transacao}{nonce}"
        
        # Gera o hash SHA-256
        hash_resultado = hashlib.sha256(texto_base.encode('utf-8')).hexdigest()
        
        if nonce % 50000 == 0:
            print(f"Tentativa {nonce}: {hash_resultado}")
            
        # Verifica se encontrou a solução
        if hash_resultado.startswith(prefixo_alvo):
            tempo_total = time.time() - inicio_tempo
            
            print("\n" + "=" * 60)
            print(" [!!!] BLOCO MINERADO COM SUCESSO [!!!] ")
            print("=" * 60)
            print(f"Conteúdo original : {dados_transacao}")
            print(f"Nonce Vencedor    : {nonce}")
            print(f"Hash Encontrado   : {hash_resultado}")
            print(f"Tempo de execução : {tempo_total:.3f} segundos")
            print("=" * 60)
            break
            
        # Se não achou, incrementa o nonce e tenta de novo
        nonce += 1

if __name__ == "__main__":

    bloco_exemplo = "polichain"
    
    dificuldade_zeros = 4
    
    minerar_bloco(bloco_exemplo, dificuldade_zeros)