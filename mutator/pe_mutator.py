import lief
import random
import time
import struct

class PEMutator:
    """
    Handles safe, functionality-preserving mutations on Windows PE files using LIEF.
    """

    def __init__(self, binary_bytes: bytes):
        self.binary_bytes = list(binary_bytes)
        # Parse the binary immediately to ensure it's valid
        try:
            self.pe = lief.PE.parse(self.binary_bytes)
            if self.pe is None:
                raise ValueError("LIEF returned None when parsing.")
        except Exception as e:
            raise ValueError(f"Invalid PE file: {e}")

    def get_binary(self) -> bytes:
        """
        Rebuilds the PE and returns the bytes.
        """
        config = lief.PE.Builder.config_t()
        config.imports = True
        
        builder = lief.PE.Builder(self.pe, config)
        builder.build() # Perform the build process
        
        # LIEF writes to a list of ints, convert to bytes
        return bytes(builder.bytes())

    # =========================================================================
    # Level 1: Metadata Mutations
    # =========================================================================

    def time_travel(self, target_year: int = None):
        """
        Modifies the TimeDateStamp in the COFF header.
        If target_year is None, picks a random year between 2000 and 2030.
        """
        if target_year is None:
            # Random timestamp
            random_time = int(time.time()) + random.randint(-315360000, 315360000)
            self.pe.header.time_date_stamps = random_time
        else:
            # Construct timestamp for Jan 1st of target_year
            t = time.mktime((target_year, 1, 1, 0, 0, 0, 0, 0, 0))
            self.pe.header.time_date_stamps = int(t)
        
        return True

    def checksum_scramble(self):
        """
        Randomizes the Optional Header Checksum.
        Real malware often has invalid checksums.
        """
        self.pe.optional_header.checksum = random.randint(0, 0xFFFFFFFF)
        return True

    def section_rename(self):
        """
        Renames existing sections to random standard-looking names.
        """
        common_names = [".text", ".data", ".rdata", ".idata", ".reloc", ".bss", ".code", ".data1"]
        
        for section in self.pe.sections:
            if random.random() > 0.5: # 50% chance to rename a section
                new_name = random.choice(common_names)
                # Ensure name is not too long (PE limit is 8 chars usually)
                section.name = new_name[:8]
        return True

    def debug_strip(self):
        """
        Removes the debug directory if it exists.
        """
        if self.pe.has_debug:
            # LIEF 0.14+ allows removing data directories directly or via clear_debug
            # For safety in this wrapper, we will try to clear entries
            self.pe.data_directories[lief.PE.DataDirectory.TYPES.DEBUG_DIR].rva = 0
            self.pe.data_directories[lief.PE.DataDirectory.TYPES.DEBUG_DIR].size = 0
            # Note: Deep stripping might require raw byte manipulation, 
            # LIEF's builder handles the directory structure.
        return True

    # =========================================================================
    # Level 2: Structural Mutations
    # =========================================================================

    def overlay_append(self, min_bytes=1024, max_bytes=10240, entropy_target=None):
        """
        Appends bytes to the end of the file (Overlay).
        entropy_target: None (Random), 'low' (Zeros), 'high' (Random).
        """
        size = random.randint(min_bytes, max_bytes)
        
        if entropy_target == 'low':
            # Append Zeros
            payload = [0] * size
        else:
            # Append Random High-Entropy Data
            payload = [random.randint(0, 255) for _ in range(size)]
        
        # LIEF doesn't strictly have an "overlay" object in the Builder, 
        # but we can add a section or simply append raw bytes after rebuild.
        # HOWEVER, LIEF 0.17+ handles overlay persistence.
        # The safest way within LIEF logic is adding a new section or resource.
        # But standard "Overlay" is outside PE scope.
        
        # Let's use the "Add Section" approach for LIEF-native handling 
        # OR simply append to the raw bytes if we want a true overlay.
        # Here we implement TRUE OVERLAY (post-build append) is handled by the environment usually.
        # Let's implement "Section Padding" here which is cleaner for LIEF.
        
        # Create a new section acting as overlay
        section = lief.PE.Section(".ovl")
        section.content = payload
        section.characteristics = lief.PE.Section.CHARACTERISTICS.CNT_INITIALIZED_DATA | lief.PE.Section.CHARACTERISTICS.MEM_READ
        self.pe.add_section(section)
        return True

    def add_import(self, dll_name="kernel32.dll", func_name="Sleep"):
        """
        Injects a new import entry.
        """
        lib = self.pe.add_import(dll_name)
        lib.add_entry(func_name)
        return True
