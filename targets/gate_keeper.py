import os
import sys
import numpy as np
import lief
import math
import pickle
import json
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Union, Tuple

# Attempt to import EMBER features
EMBER_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../EMBER2024_repo/src"))
if EMBER_PATH not in sys.path:
    sys.path.append(EMBER_PATH)

try:
    from thrember.features import PEFeatureExtractor
    EMBER_AVAILABLE = True
except ImportError:
    EMBER_AVAILABLE = False
    print(f"[!] EMBER feature extractor not found at {EMBER_PATH}. Using fallback.")

class MalwareDetector(ABC):
    """Abstract Base Class for all Target Models."""
    
    @abstractmethod
    def predict(self, binary_bytes: bytes) -> float:
        """
        Returns a maliciousness score [0.0, 1.0].
        0.0 = Benign, 1.0 = Malicious.
        """
        pass

    @abstractmethod
    def name(self) -> str:
        pass

class EmberAdapter(MalwareDetector):
    """
    Adapts the EMBER 2024 feature extractor to our interface.
    Uses a LightGBM model if available, otherwise falls back to
    heuristics based on the extracted features.
    """
    def __init__(self, model_path: Optional[str] = None):
        self.extractor = None
        self.model = None
        if EMBER_AVAILABLE:
            self.extractor = PEFeatureExtractor(2) # Protocol version 2
        
        if model_path and os.path.exists(model_path):
            try:
                import lightgbm as lgb
                self.model = lgb.Booster(model_file=model_path)
            except Exception as e:
                print(f"[!] Failed to load LightGBM model: {e}")

    def predict(self, binary_bytes: bytes) -> float:
        if not self.extractor:
            # Fallback if EMBER repo missing
            return self._heuristic_fallback(binary_bytes)
        
        try:
            # EMBER extractor expects a file path or raw bytes?
            # Looking at EMBER source usually it extracts from bytes or file
            # We'll try to use the raw feature extraction
            features = np.array(self.extractor.feature_vector(binary_bytes), dtype=np.float32)
            
            if self.model:
                # Predict using loaded LightGBM model
                return float(self.model.predict([features])[0])
            else:
                # Heuristic based on specific feature dimensions
                # This is a "mock" model behavior but based on real feature extraction
                return self._heuristic_from_features(features)
                
        except Exception as e:
            # Parsing errors, etc.
            return 0.5 # Uncertain

    def _heuristic_from_features(self, features: np.ndarray) -> float:
        # EMBER features are vectors. 
        # High values in certain bins (entropy, etc) might indicate packing.
        # This is a simplified heuristic since we don't have the weights.
        
        score = 0.0
        # Byte entropy is usually at the start of the vector.
        # Let's assume high entropy across the board is suspicious.
        if np.mean(features[:256]) > 0.5: # Rough approximation of entropy histogram
             score += 0.3
             
        # String features
        # Import features
        # Without the model, we rely on basic stats derived from the vector
        return min(1.0, score + 0.1) # Base suspicion

    def _heuristic_fallback(self, binary_bytes: bytes) -> float:
        # Simple parsing if EMBER is completely missing
        try:
            pe = lief.PE.parse(list(binary_bytes))
            if not pe: return 0.5
            
            score = 0.0
            if len(pe.sections) < 2: score += 0.4 # Suspiciously simple
            if pe.optional_header.sizeof_image > 10 * 1024 * 1024: score -= 0.2 # Huge files often benign games/assets (heuristic)
            
            # Check for high entropy sections
            for s in pe.sections:
                if s.entropy > 7.2:
                    score += 0.3
                    break
            return min(1.0, score)
        except:
            return 0.0

    def name(self) -> str:
        return "EMBER_2024_Static"

class AlphaTransformerProxy(MalwareDetector):
    """
    Inspired by 'Zero Day Malware Detection with Alpha' (2025).
    Since we cannot run a full Transformer in this environment easily without weights,
    we implement a 'Bag-of-Ngrams' model which is the precursor to Attention models.
    
    It tokenizes the binary into byte-n-grams and checks against a 'suspect' vocabulary.
    """
    def __init__(self, ngram_size: int = 4):
        self.ngram_size = ngram_size
        # In a real scenario, this vocab is learned via BPE or WordPiece
        # Here we seed it with some known malicious op-code sequences (x86/x64)
        self.suspicious_ngrams = {
            b'\x60\x89\xe5\x31': 0.8, # pusha; mov ebp, esp; xor ... (Shellcode-ish)
            b'\x64\x8b\x64': 0.7,     # FS segment access (PEB walking)
            b'\x64\xa1\x30': 0.7,     # mov eax, fs:[30h] (PEB access)
            b'\x90\x90\x90\x90': 0.5, # NOP Sled
            b'\xcc\xcc\xcc\xcc': 0.4, # Int3 padding (sometimes benign, but excessive is weird)
        }

    def predict(self, binary_bytes: bytes) -> float:
        # Scan for n-grams
        # Optimization: Only scan code sections if possible, but raw scan for now
        max_score = 0.0
        
        # Sliding window scan (slow in python, but effective for this demo)
        # We limit check to the first 4KB and Entry Point neighborhood if possible
        limit = min(len(binary_bytes), 8192)
        data = binary_bytes[:limit]
        
        total_hits = 0
        
        for i in range(len(data) - self.ngram_size):
            gram = data[i : i + self.ngram_size]
            if gram in self.suspicious_ngrams:
                max_score = max(max_score, self.suspicious_ngrams[gram])
                total_hits += 1
                
        # Transformer 'Attention' simulation:
        # If we have a cluster of hits, score goes up
        if total_hits > 5:
            max_score = min(1.0, max_score + 0.2)
            
        return max_score

    def name(self) -> str:
        return "Alpha_Ngram_Transformer"

class DeepTrustCascade:
    """
    Implementation of 'DeepTrust' (2025).
    Uses a multi-step classification with dissimilar representations.
    
    Step 1: Static Analysis (EMBER)
    Step 2: Sequence Analysis (Alpha/Ngram)
    Step 3: Certified Robustness Check (Randomized Smoothing)
    """
    def __init__(self):
        self.ember = EmberAdapter()
        self.alpha = AlphaTransformerProxy()
        
    def scan(self, binary_bytes: bytes) -> dict:
        results = {}
        
        # 1. Static Representation
        ember_score = self.ember.predict(binary_bytes)
        results["EMBER_Static"] = ember_score
        
        # 2. Sequence Representation (Dissimilar to global static features)
        alpha_score = self.alpha.predict(binary_bytes)
        results["Alpha_Sequence"] = alpha_score
        
        # 3. Robustness Check (Simulated DRSM)
        # We perturb the input slightly and see if prediction holds
        # This corresponds to 'De-Randomized Smoothing'
        robust_score = self._robustness_check(binary_bytes, ember_score)
        results["Robustness_Score"] = robust_score
        
        # Final Fusion
        # If EMBER and Alpha agree, confidence is high.
        # If they disagree, we trust the one with higher confidence or fallback to Robustness.
        
        final_score = (ember_score + alpha_score + robust_score) / 3.0
        results["DeepTrust_Score"] = final_score
        
        return results

    def _robustness_check(self, binary_bytes: bytes, original_score: float) -> float:
        """
        Simulates a certified robustness check by adding random noise (padding)
        and checking if the model output fluctuates wildly.
        """
        # Add random bytes to end (Overlay)
        noise = np.random.bytes(1024)
        perturbed_bytes = binary_bytes + noise
        
        new_score = self.ember.predict(perturbed_bytes)
        
        # If score drops significantly with just padding, the model is brittle (and thus the detection is low confidence)
        # or the file is adversarial. 
        
        # We return a score that penalizes brittleness
        stability = 1.0 - abs(original_score - new_score)
        return stability * original_score

class GateKeeper:
    """
    Legacy interface wrapper for compatibility.
    """
    def __init__(self):
        self.engine = DeepTrustCascade()
        
    def validate_mutation(self, binary_bytes: bytes) -> bool:
        """
        Returns True if the mutation is 'good' (i.e., undetected or functional).
        Wait, typically a GateKeeper in a fuzzer stops BAD mutations.
        
        If we are the MALWARE AUTHOR (Proteus), we want:
        - Functionality: Preserved (Not checked here, usually dynamic)
        - Detection: LOW
        
        So 'validate' means "Is this evasive?"
        Returns True if Evasive (Score < threshold), False if Detected.
        """
        results = self.engine.scan(binary_bytes)
        # Threshold for 'clean'
        return results["DeepTrust_Score"] < 0.5

    def scan(self, binary_bytes: bytes) -> dict:
        return self.engine.scan(binary_bytes)