import random
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from proteus.mutator.vocabulary import Vocabulary

class ExpertPolicy:
    def __init__(self):
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        
    def get_expert_action(self, code_bytes):
        """
        Returns a valid action vector [OpType, Index, Mnemonic, Op1, Op2]
        that represents a known safe mutation.
        """
        insns = list(self.md.disasm(code_bytes, 0x1000))
        if not insns:
            # Default to insert NOP at 0
            return [1, 0, Vocabulary.get_mnemonic_index("NOP"), 0, 0]
            
        # Pick a random strategy
        strategy = random.choice(["NOP", "INC", "DEC", "XOR", "SWAP"])
        
        num_insns = len(insns)
        
        if strategy == "NOP":
            # Insert NOP at random index
            idx = random.randint(0, num_insns)
            return [1, idx, Vocabulary.get_mnemonic_index("NOP"), 0, 0]
            
        elif strategy == "INC":
            # Find ADD reg, 1
            candidates = []
            for i, insn in enumerate(insns):
                if insn.mnemonic == "add" and insn.op_str.endswith(", 1"):
                     candidates.append(i)
            
            if candidates:
                idx = random.choice(candidates)
                insn = insns[idx]
                reg = insn.op_str.split(',')[0].strip()
                
                # REPLACEMENT: INC reg
                return [
                    0, # Replace
                    idx,
                    Vocabulary.get_mnemonic_index("INC"),
                    Vocabulary.get_operand_index(reg),
                    0 # None
                ]
                
        elif strategy == "DEC":
             # Find SUB reg, 1
            candidates = []
            for i, insn in enumerate(insns):
                if insn.mnemonic == "sub" and insn.op_str.endswith(", 1"):
                     candidates.append(i)
            
            if candidates:
                idx = random.choice(candidates)
                insn = insns[idx]
                reg = insn.op_str.split(',')[0].strip()
                
                # REPLACEMENT: DEC reg
                return [
                    0, # Replace
                    idx,
                    Vocabulary.get_mnemonic_index("DEC"),
                    Vocabulary.get_operand_index(reg),
                    0 
                ]

        elif strategy == "XOR":
             # Find MOV reg, 0
            candidates = []
            for i, insn in enumerate(insns):
                if insn.mnemonic == "mov" and insn.op_str.endswith(", 0"):
                     candidates.append(i)
            
            if candidates:
                idx = random.choice(candidates)
                insn = insns[idx]
                reg = insn.op_str.split(',')[0].strip()
                
                # REPLACEMENT: XOR reg, reg
                return [
                    0, 
                    idx,
                    Vocabulary.get_mnemonic_index("XOR"),
                    Vocabulary.get_operand_index(reg),
                    Vocabulary.get_operand_index(reg)
                ]
        
        # Fallback or Swap
        # For Swap, we don't really support it in the current "Synthesis" action space directly
        # The current action space is "Rewrite ONE line".
        # Swapping requires rewriting TWO lines (or internal state tracking).
        # So we'll stick to single-line mutations for pre-training the synthesis engine.
        
        # Fallback: Just Insert NOP
        idx = random.randint(0, num_insns)
        return [1, idx, Vocabulary.get_mnemonic_index("NOP"), 0, 0]
