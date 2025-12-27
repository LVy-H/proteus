from proteus.mutator.block_extractor import BlockExtractor
import os
import numpy as np
import gymnasium as gym
from gymnasium import spaces
from typing import Optional, Tuple, Dict, Any

# Assuming these are available in the python path
from proteus.mutator.pe_mutator import PEMutator
from proteus.targets.gate_keeper import GateKeeper

class ProteusEnv(gym.Env):
    """
    A Gymnasium environment for the Proteus malware evasion agent.
    
    State:
        EMBER feature vector (2381 dimensions).
        
    Actions:
        Discrete set of mutations provided by PEMutator.
        
    Reward:
        Improvement in evasion score (lower DeepTrust score is better).
    """
    
    metadata = {"render_modes": ["human"]}

    def __init__(self, binary_path: str = None, binary_bytes: bytes = None):
        super().__init__()
        
        # Load initial binary
        if binary_bytes:
            self.initial_bytes = binary_bytes
            self.binary_name = "memory_sample"
        elif binary_path and os.path.exists(binary_path):
            with open(binary_path, "rb") as f:
                self.initial_bytes = f.read()
            self.binary_name = os.path.basename(binary_path)
        else:
            # Fallback/Test mode: Create a dummy minimal PE if possible or raise error
            # For skeleton, we'll raise error if actual usage is expected
            raise ValueError("Must provide binary_path or binary_bytes")

        self.current_bytes = self.initial_bytes
        self.mutator = PEMutator(self.current_bytes)
        self.gatekeeper = GateKeeper()

        # Action Space Mapping
        self.action_mapping = {
            0: "section_rename",
            1: "add_import",
            2: "overlay_append",
            3: "time_travel",
            4: "checksum_scramble",
            5: "debug_strip",
            6: "delegate_transformer" # The "Special" action
        }
        
        # Define Action Space
        self.action_space = spaces.Discrete(len(self.action_mapping))
        
        # Define Observation Space (EMBER 2024 Vector Size is roughly 2381)
        # We use a slightly larger box to be safe or exact if known.
        # EMBER 2018 was 2381. EMBER 2024 might be different.
        # We'll inspect the GateKeeper's adapter to find out, or assume 2381 for now.
        self.feature_dim = 2381 
        self.observation_space = spaces.Box(
            low=-np.inf, 
            high=np.inf, 
            shape=(self.feature_dim,), 
            dtype=np.float32
        )

        # Tracking
        self.history = []
        self.last_score = 1.0 # Assuming worst case (malicious) start
        self.evasion_threshold = 0.5

    def _get_observation(self) -> np.ndarray:
        """
        Extracts features from the current binary bytes using the GateKeeper's EmberAdapter.
        """
        # We need to access the underlying feature extractor in GateKeeper
        # This might need a direct public method in GateKeeper or EmberAdapter
        # For now, we'll re-use the 'predict' logic or mock it if extractor isn't exposed.
        
        # Ideally, GateKeeper.engine.ember.extractor.feature_vector(bytes)
        try:
            adapter = self.gatekeeper.engine.ember
            if adapter.extractor:
                features = np.array(adapter.extractor.feature_vector(self.current_bytes), dtype=np.float32)
                return features
            else:
                # Fallback if EMBER is not loaded (e.g. in simple test env)
                return np.zeros(self.feature_dim, dtype=np.float32)
        except Exception:
            return np.zeros(self.feature_dim, dtype=np.float32)

    def reset(self, seed: Optional[int] = None, options: Optional[Dict] = None) -> Tuple[np.ndarray, Dict[str, Any]]:
        super().reset(seed=seed)
        
        # Reset state to original
        self.current_bytes = self.initial_bytes
        self.mutator = PEMutator(self.current_bytes)
        self.history = []
        
        # Initial Score
        scan_result = self.gatekeeper.scan(self.current_bytes)
        self.last_score = scan_result.get("DeepTrust_Score", 1.0)
        
        obs = self._get_observation()
        info = {"original_score": self.last_score}
        
        return obs, info

    def step(self, action: int) -> Tuple[np.ndarray, float, bool, bool, Dict[str, Any]]:
        action_name = self.action_mapping.get(int(action))
        success = False
        
        # 1. Execute Action
        try:
            if action_name == "section_rename":
                success = self.mutator.section_rename()
            elif action_name == "add_import":
                success = self.mutator.add_import()
            elif action_name == "overlay_append":
                success = self.mutator.overlay_append()
            elif action_name == "time_travel":
                success = self.mutator.time_travel()
            elif action_name == "checksum_scramble":
                success = self.mutator.checksum_scramble()
            elif action_name == "debug_strip":
                success = self.mutator.debug_strip()
            elif action_name == "delegate_transformer":
                # Agent B interaction: Use BlockExtractor to find and replace a block
                block_extractor = BlockExtractor(self.current_bytes)
                candidate_blocks = block_extractor.get_candidate_blocks()
                
                if candidate_blocks:
                    # For PoC, just pick the first block and replace with NOPs
                    offset, original_size, original_bytes = candidate_blocks[0]
                    dummy_new_bytes = b'\x90' * original_size 
                    
                    self.current_bytes = block_extractor.patch_block(offset, dummy_new_bytes)
                    success = True
                else:
                    success = False # No blocks found for transformation
            
            # Commit changes and update current bytes
            if success or action_name == "delegate_transformer":
                self.mutator = PEMutator(self.current_bytes) # Re-instantiate with potentially modified bytes
                
        except Exception as e:
            # If mutation fails (broken binary), we penalize
            success = False
            # print(f"Mutation failed: {e}")

        # 2. Calculate Reward
        scan_result = self.gatekeeper.scan(self.current_bytes)
        current_score = scan_result.get("DeepTrust_Score", 1.0)
        
        # Reward = Improvement
        reward = self.last_score - current_score
        
        # Bonus for evasion
        terminated = False
        if current_score < self.evasion_threshold:
            reward += 10.0
            terminated = True
            
        # Penalty for breaking file (if we had a functionality oracle here)
        # For now, we assume LIEF mutations are safe-ish.
        
        # Update state
        self.last_score = current_score
        self.history.append(action_name)
        
        # Truncation (max steps) is usually handled by TimeLimit wrapper, but we can set a loose check
        truncated = len(self.history) > 50
        
        obs = self._get_observation()
        info = {
            "score": current_score,
            "history": self.history,
            "action_success": success
        }
        
        return obs, reward, terminated, truncated, info

    def render(self):
        print(f"Current Score: {self.last_score:.4f} | History: {self.history}")
