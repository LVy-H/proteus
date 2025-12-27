import gymnasium as gym
from gymnasium import spaces
import numpy as np
import hashlib
from proteus.mutator.instruction_mutator import InstructionMutator
from proteus.mutator.vocabulary import Vocabulary
from proteus.utils.verification import check_equivalence

class InstructionEnv(gym.Env):
    def __init__(self, target_bytes=b'\x48\x83\xc0\x01'):
        super().__init__()
        self.initial_bytes = target_bytes
        self.current_bytes = target_bytes
        self.mutator = InstructionMutator()
        
        # Action space: [OpType, Index, Template, Reg1, Reg2, Imm]
        self.max_instructions = 16
        self.action_space = spaces.MultiDiscrete([
            3, # OpType
            self.max_instructions, # Index
            Vocabulary.size_templates(), # Template
            Vocabulary.size_registers(), # Reg1
            Vocabulary.size_registers(), # Reg2
            Vocabulary.size_immediates() # Imm
        ])
        
        self.max_len = 64
        self.observation_space = spaces.Box(low=0, high=255, shape=(self.max_len,), dtype=np.uint8)
        
        self.steps = 0
        self.last_valid_bytes = target_bytes
        self.visited_hashes = set()
        
    def reset(self, seed=None, options=None):
        super().reset(seed=seed)
        self.current_bytes = self.initial_bytes
        self.last_valid_bytes = self.initial_bytes
        self.steps = 0
        self.visited_hashes = set()
        self.visited_hashes.add(hashlib.sha256(self.current_bytes).hexdigest())
        return self._get_obs(), {}
        
    def _get_obs(self):
        arr = np.frombuffer(self.current_bytes, dtype=np.uint8)
        if len(arr) < self.max_len:
            arr = np.pad(arr, (0, self.max_len - len(arr)))
        else:
            arr = arr[:self.max_len]
        return arr
    
    def step(self, action):
        self.steps += 1
        
        op_type = int(action[0])
        index = int(action[1])
        template_idx = int(action[2])
        reg1_idx = int(action[3])
        reg2_idx = int(action[4])
        imm_idx = int(action[5])
        
        # Apply mutation (Guaranteed Syntax Validity)
        new_bytes = self.mutator.apply_template(
            self.current_bytes, op_type, index, template_idx, reg1_idx, reg2_idx, imm_idx
        )
        
        reward = 0.0
        terminated = False
        truncated = False
        
        # Check 1: Did it actually change? (Keystone might fail or NOP replace NOP)
        if not new_bytes or new_bytes == self.current_bytes:
            # No Change -> Penalty
            reward = -1.0
        else:
            # Changed!
            current_hash = hashlib.sha256(new_bytes).hexdigest()
            
            # Novelty Bonus
            if current_hash not in self.visited_hashes:
                reward += 5.0
                self.visited_hashes.add(current_hash)
            
            # Equivalence Check
            is_equiv = check_equivalence(self.initial_bytes, new_bytes)
            
            if is_equiv:
                # Huge Reward for functional equivalence
                reward += 10.0
                self.current_bytes = new_bytes
                self.last_valid_bytes = new_bytes
            else:
                # Broken semantics
                reward -= 2.0
                # Revert
                self.current_bytes = self.last_valid_bytes
        
        if len(self.current_bytes) > self.max_len:
            reward -= 5.0
            truncated = True
            
        if self.steps >= 50: 
            truncated = True
            
        return self._get_obs(), reward, terminated, truncated, {}
