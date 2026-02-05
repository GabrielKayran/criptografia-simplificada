import hashlib
import time
import random
import math
from typing import List

# CONFIGURAÇÃO GERAL DO ALGORITMO

ROUNDS = 12  # Número de rodadas do algoritmo de cifra

# Tabela de substituição (S-Box) baseada no Serpent.
# Cada valor de 4 bits (0–15) é mapeado para outro valor de 4 bits,
# introduzindo não linearidade no processo de cifragem.
S_BOX = [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12]

# Tabela inversa da S-Box, utilizada no processo de decifragem.
# Garante que a substituição possa ser revertida corretamente.
S_BOX_INV = [0] * 16
for i, v in enumerate(S_BOX):
    S_BOX_INV[v] = i

# Constantes de rodada (RCON).
# São utilizadas na expansão da chave para garantir variação
# entre as subchaves de cada rodada.
R_CON = [
    0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80,
    0x1B, 0x36, 0x6C, 0xD8,
    0xAB, 0x4D
]


# FUNÇÕES AUXILIARES
def list_to_int(bit_list: List[int]) -> int:
    """
    Converte uma lista de bits (MSB → LSB) em um inteiro.
    Essa representação facilita operações como deslocamentos
    e XOR durante a cifragem.
    """
    out = 0
    for bit in bit_list:
        out = (out << 1) | bit
    return out


def int_to_list(n: int, length: int) -> List[int]:
    """
    Converte um inteiro em uma lista de bits de tamanho fixo,
    preservando a ordem MSB → LSB.
    """
    return [int(b) for b in format(n, f'0{length}b')]


def get_coprime_stride(n: int) -> int:
    """
    Seleciona um valor de 'stride' que seja coprimo com n.
    Essa propriedade é essencial para garantir que a permutação
    de bits seja bijetiva (reversível).
    """
    stride = 11
    while math.gcd(stride, n) != 1:
        stride += 2
    return stride


def get_dynamic_pbox(n: int) -> List[int]:
    """
    Gera uma P-Box dinâmica para um bloco de n bits.
    Cada posição i é mapeada para (i * stride) mod n,
    produzindo uma permutação completa dos bits.
    """
    stride = get_coprime_stride(n)
    return [(i * stride) % n for i in range(n)]


def get_dynamic_pbox_inv(n: int) -> List[int]:
    """
    Constrói a permutação inversa da P-Box,
    necessária para reverter o processo durante a decifragem.
    """
    mapping = get_dynamic_pbox(n)
    inv_map = [0] * n
    for i, val in enumerate(mapping):
        inv_map[val] = i
    return inv_map


# EXPANSÃO DE CHAVE
def expand_key(master_key_int: int, rounds: int, n: int) -> List[int]:
    """
    Gera as subchaves de cada rodada a partir da chave mestre.
    O processo utiliza rotações circulares e constantes de rodada
    para garantir diversidade entre as subchaves.
    """
    round_keys = []
    k = master_key_int
    mask = (1 << n) - 1

    for r in range(rounds + 1):
        # Rotação circular de 3 bits à esquerda
        k = ((k << 3) | (k >> (n - 3))) & mask

        # Mistura com constante de rodada
        if r < len(R_CON):
            if n >= 8:
                k ^= R_CON[r]
            else:
                k ^= (R_CON[r] & mask)

        round_keys.append(k)

    return round_keys


# PERMUTAÇÃO DE BITS (P-BOX)
def apply_p_box_fast(state: int, n: int, mapping: List[int]) -> int:
    """
    Aplica a permutação de bits definida pela P-Box.
    Cada bit do estado é realocado conforme o mapeamento,
    promovendo a difusão da informação.
    """
    new_state = 0

    for i in range(n):
        if (state >> (n - 1 - i)) & 1:
            target_pos = n - 1 - mapping[i]
            new_state |= (1 << target_pos)

    return new_state


# INTERFACE DE CIFRAGEM
def GEN(seed: List[int]) -> List[int]:
    """
    Gera uma chave (lista de bits) a partir de uma semente usando SHA-256.
    A saída tem tamanho 4 * len(seed). Um contador é usado para "estender" o material
    caso sejam necessários mais bits.
    """
    n_seed = len(seed)
    target_len = 4 * n_seed

    seed_str = "".join(map(str, seed))
    bits = []
    counter = 0

    while len(bits) < target_len:
        h_input = seed_str.encode() + counter.to_bytes(4, 'big')  # muda a entrada a cada iteração
        h_val = hashlib.sha256(h_input).digest()                  # 32 bytes = 256 bits

        for byte in h_val:
            bits.extend([int(b) for b in format(byte, '08b')])    # byte -> 8 bits

        counter += 1

    return bits[:target_len]


def ENC(K: List[int], M: List[int]) -> List[int]:
    """
    Cifra um bloco M com a chave K (mesmo tamanho).
    Estrutura: whitening inicial, e em cada rodada:
      (1) S-Box em nibbles (4 bits), (2) P-Box (permuta bits), (3) XOR com subchave.
    """
    n = len(M)
    if len(K) != n:
        raise ValueError("Chave e mensagem devem ter o mesmo tamanho.")

    state = list_to_int(M)
    key_int = list_to_int(K)

    p_box_map = get_dynamic_pbox(n)                 # mapeamento da permutação de bits
    round_keys = expand_key(key_int, ROUNDS, n)     # subchaves por rodada

    state ^= round_keys[0]  # whitening: mistura inicial com subchave

    for r in range(ROUNDS):
        # --- S-Box: substitui cada grupo de 4 bits (nibble) ---
        new_s = 0
        for i in range(0, n, 4):
            shift = n - 4 - i                       # posição do nibble (MSB -> LSB)
            nibble = (state >> shift) & 0xF         # extrai 4 bits
            new_s |= (S_BOX[nibble] << shift)       # substitui e recoloca no mesmo lugar
        state = new_s

        # --- P-Box: permuta os bits para espalhar a informação ---
        if r < ROUNDS - 1:                          # (não aplica na última rodada)
            state = apply_p_box_fast(state, n, p_box_map)

        state ^= round_keys[r + 1]                  # key mixing: XOR com subchave da rodada

    return int_to_list(state, n)


def DEC(K: List[int], C: List[int]) -> List[int]:
    """
    Decifra um bloco C com a chave K (mesmo tamanho), revertendo ENC.
    Rodadas em ordem reversa: desfaz XOR da subchave, desfaz P-Box, desfaz S-Box,
    e ao final desfaz o whitening.
    """
    n = len(C)
    if len(K) != n:
        raise ValueError("Chave e cifra devem ter o mesmo tamanho.")

    state = list_to_int(C)
    key_int = list_to_int(K)

    p_box_inv = get_dynamic_pbox_inv(n)             # permutação inversa
    round_keys = expand_key(key_int, ROUNDS, n)     # mesmas subchaves do ENC

    for r in reversed(range(ROUNDS)):
        state ^= round_keys[r + 1]                  # desfaz key mixing

        if r < ROUNDS - 1:                          # desfaz P-Box onde ela foi aplicada
            state = apply_p_box_fast(state, n, p_box_inv)

        # --- S-Box inversa: desfaz a substituição de nibbles ---
        new_s = 0
        for i in range(0, n, 4):
            shift = n - 4 - i
            nibble = (state >> shift) & 0xF
            new_s |= (S_BOX_INV[nibble] << shift)
        state = new_s

    state ^= round_keys[0]                          # desfaz whitening
    return int_to_list(state, n)


# TESTES E AVALIAÇÃO
def teste_colisao_exaustiva():
    print("\n[4] TESTE DE COLISÃO / BIJEÇÃO (Brute-Force em Bloco Pequeno)")
    print("    Verificando se existem duas mensagens diferentes que geram a mesma cifra...")
    

    seed_mini = [1, 0, 1, 0] 
    key_mini = GEN(seed_mini)
    n_mini = len(key_mini) # 16 bits
    
    print(f"    Tamanho do Bloco de Teste: {n_mini} bits")
    print(f"    Espaço de Busca: 2^{n_mini} ({2**n_mini} combinações)")
    print("    Processando...")

    start = time.perf_counter()
    
    cifras_vistas = set()
    colisoes = 0
    
    total_comb = 2**n_mini
    
    for i in range(total_comb):
        m_list = int_to_list(i, n_mini)
        
        c_list = tuple(ENC(key_mini, m_list))
        
        if c_list in cifras_vistas:
            colisoes += 1
            print(f"    [ALERTA] Colisão encontrada na entrada {i}!")
            break
        
        cifras_vistas.add(c_list)
        
    duration = time.perf_counter() - start
    
    print(f"    Tempo: {duration:.4f}s")
    print(f"    Entradas Testadas: {total_comb}")
    print(f"    Saídas Únicas:     {len(cifras_vistas)}")
    print(f"    Colisões:          {colisoes}")
    
    if colisoes == 0 and len(cifras_vistas) == total_comb:
        print("    Status: [SUCESSO] A cifra é uma permutação perfeita (Bijetora).")
    else:
        print("    Status: [FALHA] A cifra perde informações (não reversível).")

def run_tests():
    print("--- RELATÓRIO FINAL DE AUDITORIA ---")

    # 1. Bijectivity Check
    print("\n[1] VERIFICAÇÃO DE BIJEÇÃO DA P-BOX")
    seed_prob = [1] * 11 
    key_p = GEN(seed_prob)
    n_prob = len(key_p)
    stride = get_coprime_stride(n_prob)
    gcd_val = math.gcd(stride, n_prob)
    
    print(f"    Tamanho do Bloco: {n_prob}")
    print(f"    Stride (Passo): {stride} (MDC={gcd_val})")
    print(f"    Bijeção Garantida: {'[SIM]' if gcd_val == 1 else '[NAO]'}")

    # 2. Functional Check
    print("\n[2] INTEGRIDADE FUNCIONAL (Round-Trip)")
    M = [random.randint(0, 1) for _ in range(n_prob)] 
    C = ENC(key_p, M)
    P = DEC(key_p, C)
    print(f"    Status: {'[SUCESSO]' if P == M else '[FALHA]'}")

    # 3. Statistical Analysis
    print("\n[3] ANÁLISE ESTATÍSTICA (Monte Carlo)")
    
    total_diff = 0
    total_conf = 0
    iterations = 2000
    seed_len = 8 
    block_len = 4 * seed_len 
    total_bits = iterations * block_len
    
    start = time.perf_counter()
    for _ in range(iterations):
        # Setup
        seed = [random.randint(0, 1) for _ in range(seed_len)]
        k_list = GEN(seed)
        m_list = [random.randint(0, 1) for _ in range(block_len)]
        c_base = ENC(k_list, m_list)
        
        # Diffusion (Message Flip)
        m_flip = m_list[:]
        m_flip[random.randint(0, block_len - 1)] ^= 1
        c_diff = ENC(k_list, m_flip)
        total_diff += sum(b1 != b2 for b1, b2 in zip(c_base, c_diff))
        
        # Confusion (Seed Flip -> New Key)
        seed_flip = seed[:]
        seed_flip[random.randint(0, seed_len - 1)] ^= 1
        k_flip = GEN(seed_flip)
        c_conf = ENC(k_flip, m_list)
        total_conf += sum(b1 != b2 for b1, b2 in zip(c_base, c_conf))
        
    duration = time.perf_counter() - start
    
    pct_diff = (total_diff / total_bits) * 100
    pct_conf = (total_conf / total_bits) * 100
    
    print(f"    Tempo: {duration:.4f}s")
    print(f"    A. Difusão:  {pct_diff:.2f}% {aval_status(pct_diff)}")
    print(f"    B. Confusão: {pct_conf:.2f}% {aval_status(pct_conf)}")

    # [4] new test: Exhaustive Collision Test
    teste_colisao_exaustiva()

def aval_status(pct):
    if abs(50 - pct) < 2.5: return "[BOA DIFUSÃO]"
    return "[VIÉS DETECTADO]"

if __name__ == "__main__":
    run_tests()