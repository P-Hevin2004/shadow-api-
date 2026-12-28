"""
ShadowHunter — AI Pipeline
============================
This package contains the 3-layer AI pipeline for intelligent threat analysis:

    Layer 1: Structural Classifier (Random Forest)
        - Classifies API endpoints by path structure

    Layer 2: Behavioral Anomaly Detector (Isolation Forest)
        - Flags anomalous traffic patterns from server logs

    Layer 3: LLM Threat Reporter (Google Gemini)
        - Generates human-readable SOC threat reports
"""
