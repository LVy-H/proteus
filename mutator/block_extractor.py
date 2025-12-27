import lief
import capstone
from typing import List, Tuple

class BlockExtractor:
    """
    Identifies and extracts code blocks from a PE binary that are suitable 
    for localized mutation by the Transformer agent.
    """

    def __init__(self, binary_bytes: bytes):
        self.binary_bytes = list(binary_bytes)
        self.pe = lief.PE.parse(self.binary_bytes)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32) # Default to 32-bit, need to detect 64
        
        # Detect architecture
        if self.pe.header.machine == lief.PE.Header.MACHINE_TYPES.AMD64:
             self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def get_candidate_blocks(self, min_size=64, max_size=512) -> List[Tuple[int, int, bytes]]:
        """
        Returns a list of candidates from the .text section.
        Format: [(offset, size, bytes), ...]
        """
        candidates = []
        text_section = self.pe.get_section(".text")
        if not text_section:
            return []

        # Get raw data and virtual address
        data = bytes(text_section.content)
        va = text_section.virtual_address
        
        # Simple strategy: Sliding window of basic blocks?
        # For now, let's just chunk the section into mutate-able windows.
        # A real implementation would look for function prologues/epilogues.
        
        # We will iterate and try to find valid instruction sequences.
        # This is a simplified "Block" finder.
        
        current_offset = 0
        limit = len(data)
        
        while current_offset < limit:
            # Create a chunk
            chunk_size = min(max_size, limit - current_offset)
            if chunk_size < min_size:
                break
                
            chunk = data[current_offset : current_offset + chunk_size]
            
            # Verify it disassembles cleanly (heuristic for "code")
            try:
                insns = list(self.md.disasm(chunk, va + current_offset))
                if len(insns) > 5: # At least 5 instructions
                    candidates.append((current_offset, chunk_size, chunk))
            except:
                pass
            
            current_offset += chunk_size
            
        return candidates

    def patch_block(self, offset: int, new_bytes: bytes) -> bytes:
        """
        Replaces the block at 'offset' (relative to .text start? No, relative to file start usually, or section start).
        Let's assume offset is relative to the .text section content for now, based on get_candidate_blocks.
        """
        # We need to apply this to the LIEF object or raw bytes.
        # Applying to raw bytes is safer for exact control.
        
        text_section = self.pe.get_section(".text")
        if not text_section:
            return bytes(self.binary_bytes)
            
        # Get section offset in file
        section_file_offset = text_section.offset
        
        # Calculate absolute file offset
        abs_offset = section_file_offset + offset
        
        # Create mutable list
        new_binary = list(self.binary_bytes)
        
        # Patch
        for i, b in enumerate(new_bytes):
            if abs_offset + i < len(new_binary):
                new_binary[abs_offset + i] = b
                
        return bytes(new_binary)