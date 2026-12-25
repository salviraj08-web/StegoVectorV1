import React, { useState, useEffect, useRef } from 'react';

export default function App() {
  const [activeTab, setActiveTab] = useState('embed');

  // ─── Encoder State ───
  const [encFile, setEncFile] = useState(null);
  const [encKey, setEncKey] = useState('');
  const [encStyle, setEncStyle] = useState('auto');
  const [encLoading, setEncLoading] = useState(false);
  const [encResult, setEncResult] = useState(null);
  const [aiTheme, setAiTheme] = useState(null);
  const [encDragOver, setEncDragOver] = useState(false);

  // ─── Decoder State ───
  const [decFile, setDecFile] = useState(null);
  const [decKey, setDecKey] = useState('');
  const [decLoading, setDecLoading] = useState(false);
  const [decResult, setDecResult] = useState(null);
  const [decDragOver, setDecDragOver] = useState(false);

  // ─── Analyzer State ───
  const [inspectFile, setInspectFile] = useState(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectResult, setInspectResult] = useState(null);
  const [inspectDragOver, setInspectDragOver] = useState(false);

  // ─── Categories & Styles ───
  const [categories, setCategories] = useState([]);

  // ─── Status Toasts ───
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [copiedKey, setCopiedKey] = useState(false);

  const encInputRef = useRef(null);
  const decInputRef = useRef(null);
  const inspectInputRef = useRef(null);

  // Load available artistic vector categories
  useEffect(() => {
    fetch('/api/categories')
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => {
        if (Array.isArray(data)) setCategories(data);
      })
      .catch((err) => console.error('Failed to load categories', err));
  }, []);

  const notify = (msg, isErr = false) => {
    if (isErr) {
      setErrorMsg(msg);
      setTimeout(() => setErrorMsg(''), 5000);
    } else {
      setSuccessMsg(msg);
      setTimeout(() => setSuccessMsg(''), 4000);
    }
  };

  // Generate random 24-character high-entropy cryptographic key
  const handleGenerateKey = () => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+';
    let key = '';
    const randomVals = new Uint8Array(24);
    window.crypto.getRandomValues(randomVals);
    for (let i = 0; i < 24; i++) {
      key += chars.charAt(randomVals[i] % chars.length);
    }
    setEncKey(key);
    notify('Generated 24-character cryptographic high-entropy key!');
  };

  const copyKeyToClipboard = () => {
    if (!encKey) return;
    navigator.clipboard.writeText(encKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
    notify('Secret key copied to clipboard!');
  };

  // Process selected file for encoder
  const processEncFile = async (file) => {
    if (!file) return;
    setEncFile(file);
    setEncResult(null);

    try {
      const res = await fetch(`/api/theme?size=${file.size}`);
      if (res.ok) {
        const data = await res.json();
        setAiTheme(data);
      }
    } catch (err) {
      console.error('Failed to fetch theme recommendation', err);
    }
  };

  const handleEncFileChange = (e) => {
    const file = e.target.files?.[0];
    processEncFile(file);
  };

  // Trigger Encryption & SVG Generation
  const handleEncode = async () => {
    if (!encFile) return notify('Please select a target file to hide.', true);
    if (!encKey.trim()) return notify('Secret encryption key is required. Please enter a key or click 🎲 Random Key.', true);
    setEncLoading(true);
    setEncResult(null);

    const formData = new FormData();
    formData.append('file', encFile);
    formData.append('key', encKey.trim());
    if (encStyle && encStyle !== 'auto') {
      formData.append('style', encStyle);
    }

    try {
      const res = await fetch('/api/encode', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Encryption & synthesis failed');

      setEncResult(data);
      notify('Vector stego-artwork synthesized successfully!');
    } catch (err) {
      notify(err.message, true);
    } finally {
      setEncLoading(false);
    }
  };

  // Download the generated SVG
  const downloadSvg = () => {
    if (!encResult) return;
    if (encResult.download_url) {
      window.location.href = encResult.download_url;
      return;
    }
    if (encResult.svg_content) {
      const blob = new Blob([encResult.svg_content], { type: 'image/svg+xml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'secure_art.svg';
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  // Trigger Decryption
  const handleDecode = async () => {
    if (!decFile) return notify('Please select a Stego SVG file.', true);
    if (!decKey.trim()) return notify('Please enter your secret decryption key.', true);
    setDecLoading(true);
    setDecResult(null);

    const formData = new FormData();
    formData.append('file', decFile);
    formData.append('key', decKey.trim());

    try {
      const res = await fetch('/api/decode', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Decryption & authentication failed');

      setDecResult(data);
      notify(`Authentication SUCCESS! Recovered ${data.plaintext_bytes.toLocaleString()} bytes.`);
    } catch (err) {
      notify(err.message, true);
    } finally {
      setDecLoading(false);
    }
  };

  // Download decrypted file
  const downloadDecrypted = () => {
    if (!decResult) return;
    if (decResult.download_url) {
      window.location.href = decResult.download_url;
      return;
    }
    if (!decResult.data_base64) return;
    const byteCharacters = atob(decResult.data_base64);
    const byteNumbers = new Array(byteCharacters.length);
    for (let i = 0; i < byteCharacters.length; i++) {
      byteNumbers[i] = byteCharacters.charCodeAt(i);
    }
    const byteArray = new Uint8Array(byteNumbers);
    const blob = new Blob([byteArray]);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decResult.filename || 'recovered_payload.bin';
    a.click();
    URL.revokeObjectURL(url);
  };

  // Process inspection file
  const processInspectFile = async (file) => {
    if (!file) return;
    setInspectFile(file);
    setInspectLoading(true);
    setInspectResult(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await fetch('/api/inspect', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Inspection failed');
      setInspectResult(data);
      notify('Vector entropy & modulus analysis complete!');
    } catch (err) {
      notify(err.message, true);
    } finally {
      setInspectLoading(false);
    }
  };

  const handleInspect = (e) => {
    const file = e.target.files?.[0];
    processInspectFile(file);
  };

  // Format file size helper
  const formatSize = (bytes) => {
    if (!bytes && bytes !== 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="app-container">
      {/* ══════════════════════════════════════════════════════════════════════ */}
      {/* HEADER & TOP NAVBAR                                                  */}
      {/* ══════════════════════════════════════════════════════════════════════ */}
      <header className="app-header">
        <div className="brand-wrapper">
          <div className="brand-icon-box">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div>
            <div className="brand-title-row">
              <h1 className="brand-title">StegoVECTOR</h1>
              <span className="brand-badge">RESEARCH BENCH</span>
            </div>
            <p className="brand-subtitle">Cryptographic Vector Steganography & Verification Workbench</p>
          </div>
        </div>

        {/* Technical Specification Chips */}
        <div className="security-tags">
          <div className="tech-chip" title="Authenticated Symmetric Encryption (RFC 8439)">
            <span className="chip-dot" />
            <span>ChaCha20-Poly1305</span>
          </div>
          <div className="tech-chip chip-teal" title="Message Authentication Code (FIPS 198)">
            <span className="chip-dot" />
            <span>HMAC-SHA256</span>
          </div>
          <div className="tech-chip chip-emerald" title="Discrete Vector Modulo Carrier">
            <span className="chip-dot" />
            <span>Modulo-Y Stego</span>
          </div>
        </div>
      </header>

      {/* Notifications */}
      {errorMsg && (
        <div className="status-msg status-error" style={{ marginBottom: '1.5rem' }}>
          <span>⚠️</span> <span>{errorMsg}</span>
        </div>
      )}
      {successMsg && (
        <div className="status-msg status-success" style={{ marginBottom: '1.5rem' }}>
          <span>✅</span> <span>{successMsg}</span>
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════════ */}
      {/* NAVIGATION TABS (SEGMENTED CONTROL)                                  */}
      {/* ══════════════════════════════════════════════════════════════════════ */}
      <div className="tabs-nav-container">
        <nav className="segmented-nav">
          <button
            className={`tab-btn ${activeTab === 'embed' ? 'active' : ''}`}
            onClick={() => setActiveTab('embed')}
          >
            <span className="tab-icon">🔐</span>
            <span>STEGO-ENCODER</span>
          </button>
          <button
            className={`tab-btn ${activeTab === 'extract' ? 'active' : ''}`}
            onClick={() => setActiveTab('extract')}
          >
            <span className="tab-icon">🔓</span>
            <span>STEGO-DECODER</span>
          </button>
          <button
            className={`tab-btn ${activeTab === 'inspect' ? 'active' : ''}`}
            onClick={() => setActiveTab('inspect')}
          >
            <span className="tab-icon">📊</span>
            <span>VECTOR ANALYZER</span>
          </button>
        </nav>
      </div>

      {/* ══════════════════════════════════════════════════════════════════════ */}
      {/* TAB 1: ENCODER                                                        */}
      {/* ══════════════════════════════════════════════════════════════════════ */}
      {activeTab === 'embed' && (
        <div className="studio-grid">
          {/* Controls Column */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <div className="glass-card">
              <div className="card-header-row">
                <h2 className="card-title">
                  <span>1. Select Target Secret File</span>
                </h2>
                {encFile && (
                  <span className="tech-chip chip-cyan" style={{ fontSize: '0.68rem', padding: '0.2rem 0.6rem' }}>
                    {formatSize(encFile.size)}
                  </span>
                )}
              </div>
              <p className="card-desc">Conceal any arbitrary binary payload (PDF, Office Doc, Images, Code, Archives) into synthetic vector math.</p>

              {/* Interactive Drag & Drop Zone */}
              <div className="dropzone-container">
                <div
                  className={`dropzone ${encDragOver ? 'drag-over' : ''} ${encFile ? 'has-file' : ''}`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setEncDragOver(true);
                  }}
                  onDragLeave={() => setEncDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setEncDragOver(false);
                    const file = e.dataTransfer.files?.[0];
                    processEncFile(file);
                  }}
                  onClick={() => encInputRef.current?.click()}
                >
                  <input
                    ref={encInputRef}
                    type="file"
                    style={{ display: 'none' }}
                    onChange={handleEncFileChange}
                  />

                  {encFile ? (
                    <div className="selected-file-card" onClick={(e) => e.stopPropagation()}>
                      <div className="file-info-col">
                        <span className="file-ext-badge">
                          {encFile.name.split('.').pop()?.toUpperCase() || 'FILE'}
                        </span>
                        <div>
                          <div className="file-name-text" title={encFile.name}>{encFile.name}</div>
                          <div className="file-size-text">{formatSize(encFile.size)}</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-remove-file"
                        title="Remove file"
                        onClick={() => {
                          setEncFile(null);
                          setAiTheme(null);
                          setEncResult(null);
                        }}
                      >
                        ✕
                      </button>
                    </div>
                  ) : (
                    <>
                      <div className="dropzone-icon-pulse">
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <circle cx="12" cy="12" r="3" />
                          <path d="M12 2v3m0 14v3M2 12h3m14 0h3" />
                          <circle cx="12" cy="12" r="8" strokeDasharray="3 3" />
                        </svg>
                      </div>
                      <div className="dropzone-text-row">
                        <span className="btn-browse-pill">Browse File</span>
                        <span className="dropzone-or-text">or drag and drop payload here</span>
                      </div>
                      <span className="dropzone-hint">
                        Supports any file up to 50MB • Encrypted via ChaCha20-Poly1305 before vector embedding
                      </span>
                    </>
                  )}
                </div>
              </div>

              {/* AI Theme Bifurcation Card */}
              {aiTheme && (
                <div className="ai-theme-card">
                  <div className="ai-theme-header">
                    <span style={{ fontSize: '0.78rem', fontWeight: 700, color: '#e0e7ff', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <span>🧠</span> AI THEME BIFURCATION
                    </span>
                    <span className="ai-theme-badge" style={{ borderColor: aiTheme.badge_color, color: aiTheme.badge_color }}>
                      {aiTheme.tier}
                    </span>
                  </div>
                  <div className="ai-theme-title">{aiTheme.name}</div>
                  <p className="ai-theme-desc">{aiTheme.description}</p>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.4rem' }}>
                    <span className="code-font" style={{ fontSize: '0.74rem', color: '#c7d2fe' }}>
                      Target Vector Density: ~{aiTheme.elements_needed.toLocaleString()} points
                    </span>
                    <span className="code-font" style={{ fontSize: '0.74rem', color: '#34d399' }}>
                      Capacity Optimal
                    </span>
                  </div>
                </div>
              )}

              {/* Real-Time Pre-analysis Metrics (Payload Capacity & Modulus Estimator) */}
              {encFile && (
                <div className="metrics-grid-container">
                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Payload Size</span>
                      <span style={{ fontSize: '0.7rem', color: '#22d3ee' }}>RAW</span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main">{formatSize(encFile.size)}</span>
                    </div>
                    <div className="progress-bar-bg">
                      <div className="progress-bar-fill fill-cyan" style={{ width: '100%' }} />
                    </div>
                  </div>

                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Auth Token + Poly</span>
                      <span style={{ fontSize: '0.7rem', color: '#a78bfa' }}>+48 B TAG</span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main">{formatSize(encFile.size + 48)}</span>
                    </div>
                    <div className="progress-bar-bg">
                      <div className="progress-bar-fill fill-purple" style={{ width: '100%' }} />
                    </div>
                  </div>

                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Modulus Density</span>
                      <span style={{ fontSize: '0.7rem', color: '#34d399' }}>8-BIT / PT</span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main">{Math.ceil((encFile.size + 48)).toLocaleString()}</span>
                      <span className="metric-val-unit">pts</span>
                    </div>
                    <div className="matrix-mini-grid">
                      {Array.from({ length: 8 }).map((_, i) => (
                        <div key={i} className="matrix-cell active" />
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Step 2: Encryption Key & Synth Trigger */}
            <div className="glass-card">
              <div className="card-header-row">
                <h2 className="card-title">2. Cryptographic Key & Synthesis</h2>
                <button type="button" className="btn btn-outline btn-small" onClick={handleGenerateKey}>
                  🎲 Random Key
                </button>
              </div>
              <p className="card-desc">Derives the ChaCha20 cipher key, HMAC authentication tag, and procedural PRNG seed.</p>

              <div className="input-group">
                <div className="input-label-row">
                  <label className="input-label">Secret Passphrase / Key</label>
                  {encKey && (
                    <span style={{ fontSize: '0.72rem', color: encKey.length >= 16 ? '#34d399' : '#f59e0b', fontFamily: 'var(--font-mono)' }}>
                      {encKey.length >= 16 ? '● High Entropy' : '● Moderate'}
                    </span>
                  )}
                </div>
                <div className="text-input-wrapper">
                  <input
                    type="text"
                    className="text-input"
                    placeholder="Enter secret passphrase (or generate random key)"
                    value={encKey}
                    onChange={(e) => setEncKey(e.target.value)}
                  />
                  {encKey && (
                    <button
                      type="button"
                      className="input-action-btn"
                      onClick={copyKeyToClipboard}
                    >
                      {copiedKey ? '✓ Copied' : 'Copy'}
                    </button>
                  )}
                </div>
              </div>

              {/* Optional Vector Generator Style Selection */}
              {categories.length > 0 && (
                <div className="input-group" style={{ marginTop: '0.25rem' }}>
                  <label className="input-label">Artistic Vector Synthesizer Style</label>
                  <select
                    className="text-input"
                    value={encStyle}
                    onChange={(e) => setEncStyle(e.target.value)}
                    style={{ cursor: 'pointer' }}
                  >
                    <option value="auto">✨ Auto (AI-Adaptive based on payload size)</option>
                    {categories.map((cat) => (
                      <option key={cat.id} value={cat.id}>
                        {cat.icon} {cat.name} ({cat.tier})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <button
                className="btn btn-primary"
                style={{ width: '100%', marginTop: '0.5rem' }}
                onClick={handleEncode}
                disabled={encLoading || !encFile || !encKey.trim()}
              >
                {encLoading ? (
                  <>
                    <span style={{ display: 'inline-block', animation: 'spin 1s linear infinite' }}>⏳</span>
                    <span>Synthesizing Cryptographic Vector Art...</span>
                  </>
                ) : (
                  <>
                    <span>✨</span>
                    <span>ENCRYPT & SYNTHESIZE SVG</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Results Column */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <div className="glass-card" style={{ height: '100%' }}>
              <div className="card-header-row">
                <h2 className="card-title">Synthesized Stego-Artwork</h2>
                {encResult && (
                  <span className="tech-chip chip-emerald" style={{ fontSize: '0.7rem' }}>
                    100% Embedded & Authenticated
                  </span>
                )}
              </div>

              {encResult ? (
                <>
                  <div className="stats-row">
                    <div className="stat-box">
                      <span className="stat-label">Ciphertext Token</span>
                      <span className="stat-val" style={{ color: '#ddd6fe' }}>
                        {formatSize(encResult.token_bytes)}
                      </span>
                    </div>
                    <div className="stat-box">
                      <span className="stat-label">Carrier SVG Size</span>
                      <span className="stat-val" style={{ color: '#a5f3fc' }}>
                        {formatSize(encResult.svg_size)}
                      </span>
                    </div>
                    <div className="stat-box">
                      <span className="stat-label">Rendered Nodes</span>
                      <span className="stat-val" style={{ color: '#fbcfe8' }}>
                        {encResult.element_count.toLocaleString()}
                      </span>
                    </div>
                  </div>

                  {encResult.is_truncated_preview && (
                    <div style={{ fontSize: '0.75rem', color: '#c4b5fd', textAlign: 'center', background: 'rgba(139, 92, 246, 0.1)', padding: '0.45rem', borderRadius: '8px' }}>
                      ⚡ High-density vector artwork optimized for browser preview. Full production SVG ({formatSize(encResult.svg_size)}) packaged for download.
                    </div>
                  )}

                  {/* SVG Canvas Previewer */}
                  <div
                    className="svg-preview-box"
                    dangerouslySetInnerHTML={{ __html: encResult.preview_svg || encResult.svg_content }}
                  />

                  <div style={{ display: 'flex', gap: '0.75rem' }}>
                    <button className="btn btn-primary" onClick={downloadSvg} style={{ flex: 1 }}>
                      <span>⬇️</span> Download secure_art.svg
                    </button>
                  </div>
                </>
              ) : (
                <div style={{ textAlign: 'center', padding: '4rem 1.5rem', color: '#64748b', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '0.75rem', flex: 1 }}>
                  <div style={{ width: '64px', height: '64px', borderRadius: '20px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.08)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.8rem', opacity: 0.7 }}>
                    🎨
                  </div>
                  <div style={{ fontSize: '0.95rem', fontWeight: 600, color: '#cbd5e1' }}>Artwork Canvas Ready</div>
                  <p style={{ fontSize: '0.82rem', color: '#64748b', maxWidth: '320px' }}>
                    Upload your secret file and click synthesize. The generated cryptographic SVG artwork will render here.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════════ */}
      {/* TAB 2: DECODER                                                        */}
      {/* ══════════════════════════════════════════════════════════════════════ */}
      {activeTab === 'extract' && (
        <div className="studio-grid">
          {/* Decoder Inputs */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <div className="glass-card">
              <div className="card-header-row">
                <h2 className="card-title">1. Upload Stego SVG Artwork</h2>
                {decFile && (
                  <span className="tech-chip chip-cyan" style={{ fontSize: '0.68rem', padding: '0.2rem 0.6rem' }}>
                    {formatSize(decFile.size)}
                  </span>
                )}
              </div>
              <p className="card-desc">Select or drop the vector SVG containing concealed cryptographic payload data.</p>

              {/* Drag and Drop Zone for Decoder */}
              <div className="dropzone-container">
                <div
                  className={`dropzone ${decDragOver ? 'drag-over' : ''} ${decFile ? 'has-file' : ''}`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDecDragOver(true);
                  }}
                  onDragLeave={() => setDecDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDecDragOver(false);
                    const file = e.dataTransfer.files?.[0];
                    if (file) {
                      setDecFile(file);
                      setDecResult(null);
                    }
                  }}
                  onClick={() => decInputRef.current?.click()}
                >
                  <input
                    ref={decInputRef}
                    type="file"
                    accept=".svg"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      if (e.target.files?.[0]) {
                        setDecFile(e.target.files[0]);
                        setDecResult(null);
                      }
                    }}
                  />

                  {decFile ? (
                    <div className="selected-file-card" onClick={(e) => e.stopPropagation()}>
                      <div className="file-info-col">
                        <span className="file-ext-badge" style={{ background: 'rgba(6, 182, 212, 0.25)', borderColor: 'rgba(6, 182, 212, 0.45)', color: '#67e8f9' }}>
                          SVG
                        </span>
                        <div>
                          <div className="file-name-text" title={decFile.name}>{decFile.name}</div>
                          <div className="file-size-text">{formatSize(decFile.size)}</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-remove-file"
                        title="Remove file"
                        onClick={() => {
                          setDecFile(null);
                          setDecResult(null);
                        }}
                      >
                        ✕
                      </button>
                    </div>
                  ) : (
                    <>
                      <div className="dropzone-icon-pulse">
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                          <polyline points="7 10 12 15 17 10" />
                          <line x1="12" y1="15" x2="12" y2="3" />
                        </svg>
                      </div>
                      <div className="dropzone-text-row">
                        <span className="btn-browse-pill" style={{ background: 'linear-gradient(135deg, #06b6d4, #3b82f6)' }}>
                          Browse SVG
                        </span>
                        <span className="dropzone-or-text">or drag and drop Stego SVG here</span>
                      </div>
                      <span className="dropzone-hint">
                        Accepts standard StegoVECTOR synthesized .svg files up to 50MB
                      </span>
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="glass-card">
              <h2 className="card-title">2. Enter Secret Decryption Key</h2>
              <p className="card-desc">Must match the exact master passphrase or random key used during encryption.</p>

              <div className="input-group">
                <input
                  type="text"
                  className="text-input"
                  placeholder="Enter secret passphrase (e.g., MasterKey2026!)"
                  value={decKey}
                  onChange={(e) => setDecKey(e.target.value)}
                />
              </div>

              <button
                className="btn btn-accent"
                style={{ width: '100%', marginTop: '0.5rem' }}
                onClick={handleDecode}
                disabled={decLoading || !decFile || !decKey.trim()}
              >
                {decLoading ? (
                  <>
                    <span style={{ display: 'inline-block', animation: 'spin 1s linear infinite' }}>⏳</span>
                    <span>Extracting & Verifying HMAC...</span>
                  </>
                ) : (
                  <>
                    <span>🔓</span>
                    <span>AUTHENTICATE & DECRYPT</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Decoder Status / Output */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <div className="glass-card" style={{ height: '100%' }}>
              <div className="card-header-row">
                <h2 className="card-title">Decryption & Verification Status</h2>
                {decResult && (
                  <span className="tech-chip chip-emerald" style={{ fontSize: '0.7rem' }}>
                    Authenticity Verified
                  </span>
                )}
              </div>

              {decResult ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1.2rem', justifyContent: 'center', flex: 1 }}>
                  <div className="sub-panel" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                      <span style={{ fontSize: '1.2rem' }}>🛡️</span>
                      <div>
                        <div style={{ fontSize: '0.76rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.04em' }}>Cryptographic Integrity</div>
                        <div style={{ fontSize: '0.9rem', fontWeight: 700, color: '#10b981' }}>HMAC-SHA256 Validated</div>
                      </div>
                    </div>
                    <span className="tech-chip chip-emerald">MATCH</span>
                  </div>

                  <div className="sub-panel" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                      <span style={{ fontSize: '1.2rem' }}>📄</span>
                      <div>
                        <div style={{ fontSize: '0.76rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.04em' }}>Detected Payload Format</div>
                        <div style={{ fontSize: '0.9rem', fontWeight: 700, color: '#c4b5fd' }}>
                          {decResult.extension.toUpperCase()} ({decResult.format_description})
                        </div>
                      </div>
                    </div>
                    <span className="file-ext-badge">{decResult.extension.replace('.', '').toUpperCase()}</span>
                  </div>

                  <div className="sub-panel" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                      <span style={{ fontSize: '1.2rem' }}>💾</span>
                      <div>
                        <div style={{ fontSize: '0.76rem', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.04em' }}>Recovered Plaintext Size</div>
                        <div style={{ fontSize: '0.9rem', fontWeight: 700, color: '#f472b6', fontFamily: 'var(--font-mono)' }}>
                          {decResult.plaintext_bytes.toLocaleString()} bytes ({formatSize(decResult.plaintext_bytes)})
                        </div>
                      </div>
                    </div>
                  </div>

                  <button
                    className="btn btn-primary"
                    onClick={downloadDecrypted}
                    style={{ width: '100%', marginTop: '0.5rem' }}
                  >
                    <span>⬇️</span> Download {decResult.filename}
                  </button>
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: '4rem 1.5rem', color: '#64748b', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '0.75rem', flex: 1 }}>
                  <div style={{ width: '64px', height: '64px', borderRadius: '20px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.08)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.8rem', opacity: 0.7 }}>
                    🛡️
                  </div>
                  <div style={{ fontSize: '0.95rem', fontWeight: 600, color: '#cbd5e1' }}>Decryption Engine Idle</div>
                  <p style={{ fontSize: '0.82rem', color: '#64748b', maxWidth: '320px' }}>
                    Upload a steganographic vector SVG and enter the secret key to extract and verify the hidden payload.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════════ */}
      {/* TAB 3: VECTOR ANALYZER                                                */}
      {/* ══════════════════════════════════════════════════════════════════════ */}
      {activeTab === 'inspect' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
          <div className="glass-card">
            <div className="card-header-row">
              <h2 className="card-title">
                <span>Deep SVG Steganographic Inspector</span>
              </h2>
              {inspectResult && (
                <span className={`tech-chip ${inspectResult.entropy_ratio > 85 ? 'chip-emerald' : 'chip-purple'}`}>
                  Entropy: {inspectResult.entropy_ratio}%
                </span>
              )}
            </div>
            <p className="card-desc">
              Execute statistical analysis across vector path coordinates, Shannon entropy randomness gauge, and mathematical coordinate modulo capacity.
            </p>

            {/* Drag & Drop Zone for Inspector */}
            <div className="dropzone-container">
              <div
                className={`dropzone ${inspectDragOver ? 'drag-over' : ''} ${inspectFile ? 'has-file' : ''}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setInspectDragOver(true);
                }}
                onDragLeave={() => setInspectDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setInspectDragOver(false);
                  const file = e.dataTransfer.files?.[0];
                  processInspectFile(file);
                }}
                onClick={() => inspectInputRef.current?.click()}
              >
                <input
                  ref={inspectInputRef}
                  type="file"
                  accept=".svg"
                  style={{ display: 'none' }}
                  onChange={handleInspect}
                />

                {inspectFile ? (
                  <div className="selected-file-card" onClick={(e) => e.stopPropagation()}>
                    <div className="file-info-col">
                      <span className="file-ext-badge" style={{ background: 'rgba(139, 92, 246, 0.25)', borderColor: 'rgba(139, 92, 246, 0.45)', color: '#c4b5fd' }}>
                        SVG
                      </span>
                      <div>
                        <div className="file-name-text" title={inspectFile.name}>{inspectFile.name}</div>
                        <div className="file-size-text">{formatSize(inspectFile.size)}</div>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn-remove-file"
                      title="Clear file"
                      onClick={() => {
                        setInspectFile(null);
                        setInspectResult(null);
                      }}
                    >
                      ✕
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="dropzone-icon-pulse">
                      {/* Microscope / Quantum Spectrum Vector Icon */}
                      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                        <path d="M6 18h8" />
                        <path d="M3 22h18" />
                        <path d="M14 22a7 7 0 1 0 0-14h-1" />
                        <path d="M9 14h2" />
                        <path d="M9 12a2 2 0 0 1-2-2V6h6v4a2 2 0 0 1-2 2Z" />
                        <path d="M12 6V3a1 1 0 0 0-1-1H9a1 1 0 0 0-1 1v3" />
                      </svg>
                    </div>
                    <div className="dropzone-text-row">
                      <span className="btn-browse-pill">
                        {inspectLoading ? 'Analyzing...' : 'Browse SVG'}
                      </span>
                      <span className="dropzone-or-text">
                        {inspectLoading ? 'Evaluating mathematical vectors...' : 'or drag and drop any SVG to inspect'}
                      </span>
                    </div>
                    <span className="dropzone-hint">
                      {inspectLoading
                        ? 'Calculating Shannon entropy & coordinate point density...'
                        : 'Instant client-server statistical evaluation • Auto-scans coordinate points & Shannon entropy'}
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Analysis Metrics Grid */}
            {inspectResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', marginTop: '0.75rem' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '1rem' }}>
                  {/* Gauge 1: Shannon Entropy */}
                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Shannon Entropy Gauge</span>
                      <span style={{ fontSize: '0.7rem', color: inspectResult.entropy_ratio > 85 ? '#34d399' : '#f87171' }}>
                        {inspectResult.entropy_ratio}% DENSITY
                      </span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main" style={{ color: inspectResult.entropy_ratio > 85 ? '#a7f3d0' : '#fca5a5' }}>
                        {inspectResult.shannon_entropy}
                      </span>
                      <span className="metric-val-unit">/ {inspectResult.max_entropy} bits</span>
                    </div>
                    <div className="progress-bar-bg">
                      <div
                        className={`progress-bar-fill ${inspectResult.entropy_ratio > 85 ? 'fill-emerald' : 'fill-purple'}`}
                        style={{ width: `${Math.min(100, inspectResult.entropy_ratio)}%` }}
                      />
                    </div>
                    <span style={{ fontSize: '0.74rem', color: inspectResult.entropy_ratio > 85 ? '#34d399' : '#fca5a5', fontWeight: 600 }}>
                      {inspectResult.entropy_ratio > 85
                        ? '● Cryptographically Uniform & Random'
                        : '● Structured / Low Entropy Distribution'}
                    </span>
                  </div>

                  {/* Gauge 2: Coordinate Modulus Matrix */}
                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Coordinate Modulus Matrix</span>
                      <span style={{ fontSize: '0.7rem', color: '#c4b5fd' }}>
                        {inspectResult.bits_per_coord} BITS/COORD
                      </span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main" style={{ color: '#ddd6fe' }}>
                        2^{inspectResult.bits_per_coord}
                      </span>
                      <span className="metric-val-unit">Modulus Base ({1 << inspectResult.bits_per_coord})</span>
                    </div>
                    <div className="matrix-mini-grid">
                      {Array.from({ length: 8 }).map((_, i) => (
                        <div
                          key={i}
                          className={`matrix-cell ${i < inspectResult.bits_per_coord ? 'active-purple' : ''}`}
                        />
                      ))}
                    </div>
                    <span style={{ fontSize: '0.74rem', color: '#94a3b8' }}>
                      Carrier Modulo: Y % {1 << inspectResult.bits_per_coord} = Byte Data
                    </span>
                  </div>

                  {/* Gauge 3: Total Stego Capacity */}
                  <div className="metric-card">
                    <div className="metric-header">
                      <span className="metric-title">Total Stego Capacity</span>
                      <span style={{ fontSize: '0.7rem', color: '#67e8f9' }}>MAX PAYLOAD</span>
                    </div>
                    <div className="metric-value-row">
                      <span className="metric-val-main" style={{ color: '#a5f3fc' }}>
                        {formatSize(inspectResult.capacity_bytes)}
                      </span>
                      <span className="metric-val-unit">({inspectResult.capacity_bits.toLocaleString()} bits)</span>
                    </div>
                    <div className="progress-bar-bg">
                      <div className="progress-bar-fill fill-cyan" style={{ width: '100%' }} />
                    </div>
                    <span style={{ fontSize: '0.74rem', color: '#94a3b8' }}>
                      Extracted across {inspectResult.element_count.toLocaleString()} geometric nodes
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
