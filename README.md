# Criptografia Simplificada

Trabalho feito pelos alunos Lucas Resende - 12211BSI286 e Gabriel Kayran - 12211BSI288.

Disciplina: Auditoria e segurança na UFU (Universidade Federal de Uberlândia).

## Sobre o `main.py`

O arquivo `main.py` implementa uma cifra de bloco simplificada baseada em operações de substituição (S-Box), permutação (P-Box) e mistura de chave (XOR), além de um esquema de expansão de chave usando SHA-256. O código define:

- Funções auxiliares para conversão entre listas de bits e inteiros.
- Geração dinâmica de P-Box e sua inversa, garantindo bijeção.
- Expansão de chave por rotações e constantes de rodada.
- As operações de cifra (`ENC`) e decifra (`DEC`).
- Rotinas de teste e auditoria: verificação de bijeção, teste de round-trip (cifrar/decifrar), análise estatística (difusão/confusão) e teste exaustivo de colisão em bloco pequeno.

Ao executar o arquivo, os testes são rodados automaticamente e exibem um relatório de auditoria no terminal.
