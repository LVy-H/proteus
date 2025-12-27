import angr
import claripy
import archinfo

def check_equivalence(original_bytes: bytes, mutated_bytes: bytes, arch_str='x86_64') -> bool:
    """
    Checks if two sequences of bytes are symbolically equivalent regarding GPRs.
    Assumes code starts at 0x1000 and runs until the end of the byte sequence.
    """
    if not original_bytes or not mutated_bytes:
        return False
        
    # We create a project for each block to isolate them, 
    # OR we can just use one project and two states if we are careful.
    # Creating projects is safer.
    
    try:
        # Load Original
        proj1 = angr.Project(
            simos=None, # Pure symbolic execution, no OS syscalls
            loader_options={
                'main_opts': {
                    'backend': 'blob',
                    'custom_arch': arch_str,
                    'base_addr': 0x1000,
                    'entry_point': 0x1000,
                }
            },
            auto_load_libs=False
        )
        # Load Mutated
        proj2 = angr.Project(
            simos=None,
            loader_options={
                'main_opts': {
                    'backend': 'blob',
                    'custom_arch': arch_str,
                    'base_addr': 0x1000,
                    'entry_point': 0x1000,
                }
            },
            auto_load_libs=False
        )
        
        # Define registers to check (System V AMD64 ABI + common ones)
        regs_to_check = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
        
        # Create initial states with identical symbolic variables
        state1 = proj1.factory.blank_state(addr=0x1000)
        state2 = proj2.factory.blank_state(addr=0x1000)
        
        initial_vars = {}
        for reg in regs_to_check:
            # 64-bit symbolic variable
            sym_var = claripy.BVS(f"init_{reg}", 64)
            initial_vars[reg] = sym_var
            setattr(state1.regs, reg, sym_var)
            setattr(state2.regs, reg, sym_var)

        # Run both to completion (end of block)
        # We assume blocks end with falling off or we run for len(bytes)
        
        simgr1 = proj1.factory.simgr(state1)
        simgr2 = proj2.factory.simgr(state2)
        
        # Step until no more active or error
        # We need to stop when IP is outside the blob
        
        end_addr1 = 0x1000 + len(original_bytes)
        end_addr2 = 0x1000 + len(mutated_bytes)
        
        # We step until we reach the end address. 
        # Note: Symbolic execution might branch. We check ALL resulting states.
        # But for "Instruction Block" linear code, we usually expect 1 path or we check all valid paths.
        # For simplicity in this MVP, we assume linear blocks (basic blocks).
        
        simgr1.explore(find=end_addr1)
        simgr2.explore(find=end_addr2)
        
        if not simgr1.found or not simgr2.found:
            # If one crashed or didn't finish, they might not be equivalent or code is bad
            return False
            
        # Compare all found states (should be 1 for basic blocks)
        # If multiple paths, we need to match them up. 
        # We'll just take the first found state for now (assuming basic block).
        
        final_state1 = simgr1.found[0]
        final_state2 = simgr2.found[0]
        
        # Check constraints compatibility?
        # We want: ForAll inputs, Regs1 == Regs2.
        # Implementation: Check if (Regs1 != Regs2) is Satisfiable. If SAT, then they differ.
        
        solver = claripy.Solver()
        # We can use state1.solver or state2.solver but we need a combined solver context if we mixed constraints?
        # Actually, the symbols are the same (BVS with same name).
        
        # Collect constraints from both? If paths diverged based on input, constraints differ.
        # For basic blocks, constraints usually empty unless conditional moves occur.
        
        for reg in regs_to_check:
            reg1 = getattr(final_state1.regs, reg)
            reg2 = getattr(final_state2.regs, reg)
            
            # Condition: reg1 != reg2
            condition = (reg1 != reg2)
            
            # We must check this condition against the path constraints of BOTH states?
            # If (PathConstraints1 AND PathConstraints2 AND reg1 != reg2) is SAT, then there is an input where they differ.
            
            # Combine constraints
            constraints = final_state1.solver.constraints + final_state2.solver.constraints
            constraints.append(condition)
            
            if solver.satisfiable(extra_constraints=constraints):
                # Found a counter-example
                return False
                
        return True
        
    except Exception as e:
        # print(f"Verification Error: {e}")
        return False
