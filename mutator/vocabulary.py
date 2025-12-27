
class Vocabulary:
    # Raw tokens
    MNEMONICS = [
        "NOP", "MOV", "LEA", "ADD", "SUB", "INC", "DEC", "XOR", "AND", "OR", 
        "NOT", "NEG", "PUSH", "POP", "TEST", "CMP"
    ]
    
    REGISTERS = [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", 
        "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"
    ]
    
    IMMEDIATES = ["0", "1", "-1", "2", "4", "8", "16", "0xFF"]
    
    # Combined Operands: Regs + Memory([Reg]) + Immediates + None
    OPERANDS = ["None"] + REGISTERS + [f"[{r}]" for r in REGISTERS] + IMMEDIATES
    
    # TEMPLATES for Valid Construction
    # Format: (Mnemonic, Op1_Type, Op2_Type)
    # Types: 0=None, 1=Reg, 2=Mem, 3=Imm
    TEMPLATES = [
        ("NOP", 0, 0),
        ("INC", 1, 0),          # INC reg
        ("DEC", 1, 0),          # DEC reg
        ("NOT", 1, 0),          # NOT reg
        ("NEG", 1, 0),          # NEG reg
        ("PUSH", 1, 0),         # PUSH reg
        ("POP", 1, 0),          # POP reg
        ("ADD", 1, 1),          # ADD reg, reg
        ("ADD", 1, 3),          # ADD reg, imm
        ("SUB", 1, 1),          # SUB reg, reg
        ("SUB", 1, 3),          # SUB reg, imm
        ("XOR", 1, 1),          # XOR reg, reg
        ("XOR", 1, 3),          # XOR reg, imm
        ("AND", 1, 1),          # AND reg, reg
        ("OR", 1, 1),           # OR reg, reg
        ("MOV", 1, 1),          # MOV reg, reg
        ("MOV", 1, 3),          # MOV reg, imm
        ("MOV", 1, 2),          # MOV reg, [reg]
        ("MOV", 2, 1),          # MOV [reg], reg
        ("LEA", 1, 2),          # LEA reg, [reg]
        ("CMP", 1, 1),          # CMP reg, reg
        ("TEST", 1, 1),         # TEST reg, reg
    ]
    
    @staticmethod
    def get_mnemonic(idx):
        if 0 <= idx < len(Vocabulary.MNEMONICS):
            return Vocabulary.MNEMONICS[idx]
        return "NOP"
        
    @staticmethod
    def get_operand(idx):
        if 0 <= idx < len(Vocabulary.OPERANDS):
            return Vocabulary.OPERANDS[idx]
        return ""
        
    @staticmethod
    def get_mnemonic_index(name):
        try:
            return Vocabulary.MNEMONICS.index(name.upper())
        except ValueError:
            return 0 
            
    @staticmethod
    def get_operand_index(name):
        try:
            return Vocabulary.OPERANDS.index(name)
        except ValueError:
            for i, op in enumerate(Vocabulary.OPERANDS):
                if op.upper() == name.upper():
                    return i
            return 0

    @staticmethod
    def size_mnemonics():
        return len(Vocabulary.MNEMONICS)
        
    @staticmethod
    def size_operands():
        return len(Vocabulary.OPERANDS)
        
    @staticmethod
    def size_templates():
        return len(Vocabulary.TEMPLATES)
    
    @staticmethod
    def size_registers():
        return len(Vocabulary.REGISTERS)
        
    @staticmethod
    def size_immediates():
        return len(Vocabulary.IMMEDIATES)
