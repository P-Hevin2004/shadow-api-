from typing import Dict

def combine_ds(m1: Dict[str, float], m2: Dict[str, float]) -> Dict[str, float]:
    m_S = m1['S'] * m2['S'] + m1['S'] * m2['U'] + m1['U'] * m2['S']
    m_N = m1['N'] * m2['N'] + m1['N'] * m2['U'] + m1['U'] * m2['N']
    m_U = m1['U'] * m2['U']
    
    K = m1['S'] * m2['N'] + m1['N'] * m2['S']
    
    if K >= 1.0:
        return {'S': 0.0, 'N': 0.0, 'U': 1.0}
        
    return {
        'S': m_S / (1.0 - K),
        'N': m_N / (1.0 - K),
        'U': m_U / (1.0 - K)
    }

def fuse_evidence_ds_adaptive(p_osint: float, p_traffic: float, p_structural: float, *,
                              osint_observed: bool = True, traffic_observed: bool = True, structural_observed: bool = True) -> float:
    all_vals = [p_osint, p_traffic, p_structural]
    all_obs = [osint_observed, traffic_observed, structural_observed]
    
    def compute_u(val, idx):
        if not all_obs[idx]:
            return 1.0
            
        other_vals = [all_vals[i] for i in range(3) if i != idx and all_obs[i]]
        if not other_vals:
            return 0.10
            
        mean_others = sum(other_vals) / len(other_vals)
        disagreement = abs(val - mean_others)
        
        u = 0.10 + 0.40 * disagreement
        return max(0.10, min(0.50, u))
        
    u_osint = compute_u(p_osint, 0)
    u_traffic = compute_u(p_traffic, 1)
    u_structural = compute_u(p_structural, 2)
    
    def create_mass(p: float, u: float) -> Dict[str, float]:
        if u >= 1.0:
            return {'S': 0.0, 'N': 0.0, 'U': 1.0}
        return {
            'S': (1.0 - u) * p,
            'N': (1.0 - u) * (1.0 - p),
            'U': u
        }
        
    m1 = create_mass(p_osint, u_osint)
    m2 = create_mass(p_traffic, u_traffic)
    m3 = create_mass(p_structural, u_structural)
    
    m12 = combine_ds(m1, m2)
    m123 = combine_ds(m12, m3)
    
    pignistic_S = m123['S'] + 0.5 * m123['U']
    return pignistic_S
