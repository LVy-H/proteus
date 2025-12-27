from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from keystone import Ks, KS_ARCH_X86, KS_MODE_64
from proteus.mutator.vocabulary import Vocabulary

class InstructionMutator:
    def __init__(self):
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.ks = Ks(KS_ARCH_X86, KS_MODE_64)
        
    def disassemble(self, code_bytes):
        return list(self.md.disasm(code_bytes, 0x1000))
        
    def assemble(self, asm_str):
        try:
            encoding, count = self.ks.asm(asm_str)
            if encoding:
                return bytes(encoding)
        except Exception:
            pass
        return None

    def apply_template(self, code_bytes, op_type, index, template_idx, reg1_idx, reg2_idx, imm_idx):
        """
        Applies a mutation using a strict template.
        """
        insns = self.disassemble(code_bytes)
        if not insns:
            lines = []
        else:
            lines = [f"{i.mnemonic} {i.op_str}" for i in insns]
            
        num_insns = len(lines)
        target_idx = 0
        if num_insns > 0:
            target_idx = index % (num_insns + 1)
            
        # 1. Construct Instruction from Template
        if template_idx >= len(Vocabulary.TEMPLATES):
            template_idx = 0
            
        mnemonic, op1_type, op2_type = Vocabulary.TEMPLATES[template_idx]
        
        # Resolve Operands
        op1_str = ""
        op2_str = ""
        
        # Reg1
        r1 = Vocabulary.REGISTERS[reg1_idx % len(Vocabulary.REGISTERS)]
        # Reg2
        r2 = Vocabulary.REGISTERS[reg2_idx % len(Vocabulary.REGISTERS)]
        # Imm
        imm = Vocabulary.IMMEDIATES[imm_idx % len(Vocabulary.IMMEDIATES)]
        
        # Op1 Construction
        if op1_type == 1: # Reg
            op1_str = r1
        elif op1_type == 2: # Mem [Reg]
            op1_str = f"QWORD PTR [{r1}]" # Explicit size
        elif op1_type == 3: # Imm (Rare for Op1)
            op1_str = imm
            
        # Op2 Construction
        if op2_type == 1: # Reg
            op2_str = r2
        elif op2_type == 2: # Mem [Reg]
            op2_str = f"QWORD PTR [{r2}]"
        elif op2_type == 3: # Imm
            op2_str = imm
            
        # Assemble Line
        if op1_type == 0:
            new_insn_str = mnemonic
        elif op2_type == 0:
            new_insn_str = f"{mnemonic} {op1_str}"
        else:
            new_insn_str = f"{mnemonic} {op1_str}, {op2_str}"
            
        # 2. Apply
        if op_type == 0: # Replace
            if num_insns > 0:
                real_idx = index % num_insns
                lines[real_idx] = new_insn_str
        elif op_type == 1: # Insert
            lines.insert(target_idx, new_insn_str)
        elif op_type == 2: # Delete
            if num_insns > 0:
                real_idx = index % num_insns
                del lines[real_idx]
                
        # 3. Assemble Block
        full_source = "; ".join(lines)
        return self.assemble(full_source)
