import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np

class CodeTransformerAgent(nn.Module):
    """
    Agent B: The Transformer Specialist.
    
    Role: Observes a block of binary code (bytes) and selects a robust 
    rewriting strategy to obfuscate it while preserving semantics.
    
    Input: Byte sequence (0-255), max length 512.
    Output: Discrete action (Rewrite Rule Index).
    """
    def __init__(self, vocab_size=257, d_model=128, nhead=4, num_layers=3, num_actions=10):
        # vocab_size=257 (0-255 bytes + 1 padding/special)
        super().__init__()
        self.d_model = d_model
        
        # 1. Token Embedding
        self.embedding = nn.Embedding(vocab_size, d_model)
        
        # 2. Positional Encoding (Learnable or Fixed)
        self.pos_encoding = nn.Parameter(torch.randn(1, 512, d_model))
        
        # 3. Transformer Encoder
        encoder_layer = nn.TransformerEncoderLayer(d_model=d_model, nhead=nhead, dim_feedforward=512, batch_first=True)
        self.transformer = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        
        # 4. Heads (Actor-Critic)
        self.actor = nn.Linear(d_model, num_actions)
        self.critic = nn.Linear(d_model, 1)
        
    def forward(self, x):
        """
        x: LongTensor of shape (batch_size, seq_len)
        """
        B, L = x.shape
        
        # Embed + Pos
        # Slice pos_encoding to length L
        x_emb = self.embedding(x) + self.pos_encoding[:, :L, :]
        
        # Transform
        # mask? For now assuming dense padded batch or single sample
        out = self.transformer(x_emb)
        
        # Pool (Mean over sequence)
        # Mask out padding if we had it, but for now simple mean
        state_rep = out.mean(dim=1) 
        
        # Outputs
        logits = self.actor(state_rep)
        value = self.critic(state_rep)
        
        return logits, value

    def get_action(self, byte_sequence: bytes, device='cpu'):
        """
        Helper for inference.
        """
        self.eval()
        # Convert bytes to tensor
        # 0-255. Pad to what? Or just variable length?
        # Transformer handles variable length if we don't batch or careful with padding.
        
        indices = [int(b) for b in byte_sequence]
        # Truncate to 512
        indices = indices[:512]
        
        tensor = torch.tensor([indices], dtype=torch.long).to(device)
        
        with torch.no_grad():
            logits, _ = self.forward(tensor)
            probs = F.softmax(logits, dim=-1)
            action = torch.multinomial(probs, 1).item()
            
        return action
