import hashlib
import time
import random
import math
from typing import List

# Configuration
ROUNDS = 12 

# Serpent S-Box 0 (High non-linearity)
S_BOX = [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12]
S_BOX_INV = [0] * 16
for i, v in enumerate(S_BOX): S_BOX_INV[v] = i

# Round Constants
R_CON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]

# --- Helper Functions ---

def list_to_int(bit_list: List[int]) -> int:
    # Converts bit list [MSB...LSB] to integer
    out = 0
    for bit in bit_list:
        out = (out << 1) | bit
    return out

def int_to_list(n: int, length: int) -> List[int]:
    # Converts integer to bit list [MSB...LSB]
    return [int(b) for b in format(n, f'0{length}b')]

def get_coprime_stride(n: int) -> int:
    # Ensures stride is coprime to n (GCD=1) for bijectivity
    stride = 11 
    while math.gcd(stride, n) != 1:
        stride += 2 
    return stride

def get_dynamic_pbox(n: int) -> List[int]:
    stride = get_coprime_stride(n)
    return [(i * stride) % n for i in range(n)]

def get_dynamic_pbox_inv(n: int) -> List[int]:
    mapping = get_dynamic_pbox(n)
    inv_map = [0] * n
    for i, val in enumerate(mapping):
        inv_map[val] = i
    return inv_map

# --- Core Cryptography ---

def expand_key(master_key_int: int, rounds: int, n: int) -> List[int]:
    round_keys = []
    k = master_key_int
    mask = (1 << n) - 1
    
    for r in range(rounds + 1):
        # Circular Rotation
        k = ((k << 3) | (k >> (n - 3))) & mask
        
        # XOR with RCON (if block size allows)
        if r < len(R_CON):
            if n >= 8: k ^= R_CON[r]
            else: k ^= (R_CON[r] & mask)
            
        round_keys.append(k)
    return round_keys

def apply_p_box_fast(state: int, n: int, mapping: List[int]) -> int:
    new_state = 0
    for i in range(n):
        # Maps index i to mapping[i] (Big-Endian logic)
        if (state >> (n - 1 - i)) & 1:
            target_pos = n - 1 - mapping[i]
            new_state |= (1 << target_pos)
    return new_state

# --- Public Interface (Spec Compliant) ---

def GEN(seed: List[int]) -> List[int]:
    # Generates key of size 4 * len(seed) using SHA-256
    n_seed = len(seed)
    target_len = 4 * n_seed
    
    seed_str = "".join(map(str, seed))
    bits = []
    counter = 0
    
    while len(bits) < target_len:
        # Use counter to extend key material
        h_input = seed_str.encode() + counter.to_bytes(4, 'big')
        h_val = hashlib.sha256(h_input).digest()
        for byte in h_val:
            bits.extend([int(b) for b in format(byte, '08b')])
        counter += 1
        
    return bits[:target_len]

def ENC(K: List[int], M: List[int]) -> List[int]:
    n = len(M)
    
    if len(K) != n:
        raise ValueError(f"Key length ({len(K)}) differs from message ({n}).")
    
    state = list_to_int(M)
    key_int = list_to_int(K)
    
    p_box_map = get_dynamic_pbox(n)
    round_keys = expand_key(key_int, ROUNDS, n)
    
    state ^= round_keys[0] # Whitening
    
    for r in range(ROUNDS):
        # S-Box Layer
        new_s = 0
        # Process MSB to LSB to maintain list alignment
        for i in range(0, n, 4):
            shift = n - 4 - i
            nibble = (state >> shift) & 0xF
            new_s |= (S_BOX[nibble] << shift)
            
        state = new_s

        # P-Box Layer
        if r < ROUNDS - 1:
            state = apply_p_box_fast(state, n, p_box_map)
            
        # Key Mixing
        state ^= round_keys[r + 1]
        
    return int_to_list(state, n)

def DEC(K: List[int], C: List[int]) -> List[int]:
    n = len(C)
    
    if len(K) != n:
        raise ValueError(f"Key length ({len(K)}) differs from cipher ({n}).")
    
    state = list_to_int(C)
    key_int = list_to_int(K)
    
    p_box_inv = get_dynamic_pbox_inv(n)
    round_keys = expand_key(key_int, ROUNDS, n)
    
    for r in reversed(range(ROUNDS)):
        state ^= round_keys[r + 1]
        
        if r < ROUNDS - 1:
            state = apply_p_box_fast(state, n, p_box_inv)
            
        new_s = 0
        # Inverse S-Box (MSB-first)
        for i in range(0, n, 4):
            shift = n - 4 - i
            nibble = (state >> shift) & 0xF
            new_s |= (S_BOX_INV[nibble] << shift)
        
        state = new_s
        
    state ^= round_keys[0]
    return int_to_list(state, n)

# --- Testing & Audit ---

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