import React, { useState, useEffect, useRef } from 'react';

const AUDIO_EXTS = new Set(['.mp3', '.wav', '.flac', '.ogg']);
const VIDEO_EXTS = new Set(['.mp4', '.mkv', '.avi', '.webm']);

export default function App() {
  const [activeTab, setActiveTab] = useState('embed');

  // Encoder
  const [encFile, setEncFile] = useState(null);
  const [encKey, setEncKey] = useState('');
  const [encStyle, setEncStyle] = useState('auto');
  const [encFormat, setEncFormat] = useState('svgz');
  const [encLoading, setEncLoading] = useState(false);
  const [encResult, setEncResult] = useState(null);
  const [aiTheme, setAiTheme] = useState(null);
  const [encDragOver, setEncDragOver] = useState(false);

  // Decoder
  const [decFile, setDecFile] = useState(null);
  const [decKey, setDecKey] = useState('');
  const [decLoading, setDecLoading] = useState(false);
  const [decResult, setDecResult] = useState(null);
  const [decDragOver, setDecDragOver] = useState(false);

  // Analyzer
  const [inspectFile, setInspectFile] = useState(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectResult, setInspectResult] = useState(null);
  const [inspectDragOver, setInspectDragOver] = useState(false);

  const [categories, setCategories] = useState([]);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [copiedKey, setCopiedKey] = useState(false);

  const encInputRef = useRef(null);
  const decInputRef = useRef(null);
  const inspectInputRef = useRef(null);

  useEffect(() => {
    fetch('/api/categories')
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => {
        if (Array.isArray(data)) setCategories(data);
      })
      .catch(() => {});
  }, []);

  const notify = (msg, isErr = false) => {
    if (isErr) {
      setErrorMsg(msg);
      setSuccessMsg('');
      setTimeout(() => setErrorMsg(''), 5000);
    } else {
      setSuccessMsg(msg);
      setErrorMsg('');
      setTimeout(() => setSuccessMsg(''), 4000);
    }
  };

  const formatSize = (bytes) => {
    if (!bytes && bytes !== 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const handleGenerateKey = () => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_+-';
    const randomVals = new Uint8Array(24);
    window.crypto.getRandomValues(randomVals);
    let key = '';
    for (let i = 0; i < 24; i++) {
      key += chars.charAt(randomVals[i] % chars.length);
    }
    setEncKey(key);
    notify('Generated 24-character high-entropy passphrase.');
  };

  const copyKeyToClipboard = () => {
    if (!encKey) return;
    navigator.clipboard.writeText(encKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 1800);
  };

  const processEncFile = async (file) => {
    if (!file) return;
    setEncFile(file);
    setEncResult(null);
    try {
      const res = await fetch(`/api/theme?size=${file.size}`);
      if (res.ok) setAiTheme(await res.json());
    } catch {
      // Optional theme preview
    }
  };

  const handleEncode = async () => {
    if (!encFile) return notify('Select a file to encrypt and embed.', true);
    if (!encKey.trim()) return notify('Enter or generate a secret passphrase.', true);
    setEncLoading(true);
    setEncResult(null);

    const formData = new FormData();
    formData.append('file', encFile);
    formData.append('key', encKey.trim());
    formData.append('output_format', encFormat);
    if (encStyle && encStyle !== 'auto') {
      formData.append('style', encStyle);
    }

    try {
      const res = await fetch('/api/encode', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Encryption and synthesis failed.');
      setEncResult(data);
      notify(`Synthesized ${data.output_format?.toUpperCase() || 'SVG'} carrier (${formatSize(data.svg_size)}).`);
    } catch (err) {
      notify(err.message, true);
    } finally {
      setEncLoading(false);
    }
  };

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
      a.download = encResult.output_format === 'svgz' ? 'secure_art.svgz' : 'secure_art.svg';
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  const handleDecode = async () => {
    if (!decFile) return notify('Select an .svg or .svgz carrier file.', true);
    if (!decKey.trim()) return notify('Enter the secret decryption passphrase.', true);
    setDecLoading(true);
    setDecResult(null);

    const formData = new FormData();
    formData.append('file', decFile);
    formData.append('key', decKey.trim());

    try {
      const res = await fetch('/api/decode', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Decryption failed.');
      setDecResult(data);
      notify(`Verified & recovered ${data.filename} (${formatSize(data.plaintext_bytes)}).`);
    } catch (err) {
      notify(err.message, true);
    } finally {
      setDecLoading(false);
    }
  };

  const downloadDecrypted = () => {
    if (!decResult) return;
    if (decResult.download_url) {
      window.location.href = decResult.download_url;
      return;
    }
    if (!decResult.data_base64) return;
    const bin = atob(decResult.data_base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes]);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decResult.filename || 'recovered_payload.bin';
    a.click();
    URL.revokeObjectURL(url);
  };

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
      if (!res.ok) throw new Error(data.detail || 'Inspection failed.');
      setInspectResult(data);
      notify('Vector analysis complete.');
    } catch (err) {
      notify(err.message, true);
    } finally {
      setInspectLoading(false);
    }
  };

  const buildPreviewDoc = (svgMarkup) => {
    if (!svgMarkup) return '';
    return `<!DOCTYPE html><html><body style="margin:0;background:#050507;display:flex;align-items:center;justify-content:center;height:100vh;overflow:hidden;">${svgMarkup.replace(
      '<svg ',
      '<svg style="max-width:100%;max-height:100%;width:auto;height:auto;" '
    )}</body></html>`;
  };

  const isAudio = decResult && AUDIO_EXTS.has((decResult.extension || '').toLowerCase());
  const isVideo = decResult && VIDEO_EXTS.has((decResult.extension || '').toLowerCase());

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div>
            <div className="brand-row">
              <span className="brand-name">StegoVECTOR</span>
              <span className="version-pill">v2.0</span>
            </div>
            <div className="brand-sub">Cryptographic Vector Steganography Studio</div>
          </div>
        </div>

        <div className="status-pills">
          <span className="spec-pill"><span className="dot" />ChaCha20-Poly1305 AEAD</span>
          <span className="spec-pill"><span className="dot dot-indigo" />scrypt KDF</span>
          <span className="spec-pill"><span className="dot dot-cyan" />SVG / SVGZ</span>
        </div>
      </header>

      {errorMsg && <div className="banner banner-error">{errorMsg}</div>}
      {successMsg && <div className="banner banner-success">{successMsg}</div>}

      <nav className="nav-tabs" aria-label="Workspace Sections">
        <button className={`nav-tab ${activeTab === 'embed' ? 'active' : ''}`} onClick={() => setActiveTab('embed')}>
          Encoder
        </button>
        <button className={`nav-tab ${activeTab === 'extract' ? 'active' : ''}`} onClick={() => setActiveTab('extract')}>
          Decoder
        </button>
        <button className={`nav-tab ${activeTab === 'inspect' ? 'active' : ''}`} onClick={() => setActiveTab('inspect')}>
          Vector Analyzer
        </button>
      </nav>

      {/* TAB 1: ENCODER */}
      {activeTab === 'embed' && (
        <div className="workspace-grid">
          <div className="stack">
            <div className="card">
              <div className="card-head">
                <h2 className="card-title">1. Payload Source</h2>
                {encFile && <span className="ext-badge">{formatSize(encFile.size)}</span>}
              </div>
              <p className="card-desc">Any binary file up to 50 MB (PDF, Office, MP3, MP4, Archives, Code).</p>

              <div
                className={`dropzone ${encDragOver ? 'drag-over' : ''} ${encFile ? 'has-file' : ''}`}
                onDragOver={(e) => { e.preventDefault(); setEncDragOver(true); }}
                onDragLeave={() => setEncDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setEncDragOver(false);
                  processEncFile(e.dataTransfer.files?.[0]);
                }}
                onClick={() => encInputRef.current?.click()}
              >
                <input
                  ref={encInputRef}
                  type="file"
                  style={{ display: 'none' }}
                  onChange={(e) => processEncFile(e.target.files?.[0])}
                />
                {encFile ? (
                  <div className="file-row" onClick={(e) => e.stopPropagation()}>
                    <div className="file-meta">
                      <span className="ext-badge">{encFile.name.split('.').pop()?.toUpperCase() || 'FILE'}</span>
                      <div>
                        <div className="file-name" title={encFile.name}>{encFile.name}</div>
                        <div className="file-size">{formatSize(encFile.size)}</div>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn-icon"
                      title="Remove file"
                      onClick={() => { setEncFile(null); setAiTheme(null); setEncResult(null); }}
                    >
                      ✕
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="dropzone-main"><strong>Click to browse</strong> or drag and drop a file</div>
                    <div className="dropzone-hint">Encrypted with ChaCha20-Poly1305 before vector embedding</div>
                  </>
                )}
              </div>

              {aiTheme && (
                <div className="ai-note">
                  <div className="ai-note-head">
                    <span>Adaptive Style Recommendation</span>
                    <span>{aiTheme.tier}</span>
                  </div>
                  <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>{aiTheme.name}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    Estimated coordinates: ~{aiTheme.elements_needed.toLocaleString()} points
                  </div>
                </div>
              )}

              {encFile && (
                <div className="metrics-row">
                  <div className="metric">
                    <div className="metric-lbl">Raw Size</div>
                    <div className="metric-val">{formatSize(encFile.size)}</div>
                  </div>
                  <div className="metric">
                    <div className="metric-lbl">AEAD Overhead</div>
                    <div className="metric-val">+{formatSize(48)}</div>
                  </div>
                  <div className="metric">
                    <div className="metric-lbl">Density</div>
                    <div className="metric-val">8 bit/pt</div>
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-head">
                <h2 className="card-title">2. Encryption &amp; Carrier Options</h2>
                <button type="button" className="btn btn-secondary btn-sm" onClick={handleGenerateKey}>
                  Generate Key
                </button>
              </div>
              <p className="card-desc">Derives a per-file scrypt key and authenticates original filename metadata.</p>

              <div className="field">
                <div className="field-head">
                  <label className="field-label">Secret Passphrase</label>
                  {encKey && (
                    <span className="code-mono" style={{ fontSize: '0.7rem', color: encKey.length >= 16 ? 'var(--accent-emerald)' : 'var(--accent-amber)' }}>
                      {encKey.length >= 16 ? 'High Entropy' : 'Moderate'}
                    </span>
                  )}
                </div>
                <div className="input-wrap">
                  <input
                    type="text"
                    className="input input-mono"
                    placeholder="Enter secret passphrase"
                    value={encKey}
                    onChange={(e) => setEncKey(e.target.value)}
                  />
                  {encKey && (
                    <button type="button" className="input-inline-btn" onClick={copyKeyToClipboard}>
                      {copiedKey ? 'Copied' : 'Copy'}
                    </button>
                  )}
                </div>
              </div>

              <div className="field">
                <label className="field-label" style={{ marginBottom: '0.35rem' }}>Carrier Format</label>
                <div className="format-toggle">
                  <button
                    type="button"
                    className={`format-opt ${encFormat === 'svgz' ? 'active' : ''}`}
                    onClick={() => setEncFormat('svgz')}
                  >
                    <span className="format-opt-title">.SVGZ (Recommended)</span>
                    <span className="format-opt-sub">Gzip compressed • 75–85% smaller</span>
                  </button>
                  <button
                    type="button"
                    className={`format-opt ${encFormat === 'svg' ? 'active' : ''}`}
                    onClick={() => setEncFormat('svg')}
                  >
                    <span className="format-opt-title">.SVG (Plain XML)</span>
                    <span className="format-opt-sub">Human-readable vector source</span>
                  </button>
                </div>
              </div>

              {categories.length > 0 && (
                <div className="field">
                  <label className="field-label" style={{ marginBottom: '0.35rem' }}>Vector Style</label>
                  <select className="select" value={encStyle} onChange={(e) => setEncStyle(e.target.value)}>
                    <option value="auto">Auto (Recommended for payload size)</option>
                    {categories.map((cat) => (
                      <option key={cat.id} value={cat.id}>{cat.name} ({cat.tier})</option>
                    ))}
                  </select>
                </div>
              )}

              <button
                className="btn btn-primary"
                style={{ width: '100%' }}
                onClick={handleEncode}
                disabled={encLoading || !encFile || !encKey.trim()}
              >
                {encLoading ? 'Encrypting & Synthesizing...' : `Encrypt & Generate ${encFormat.toUpperCase()}`}
              </button>
            </div>
          </div>

          <div className="card">
            <div className="card-head">
              <h2 className="card-title">Synthesized Carrier</h2>
              {encResult && <span className="badge-ok">AEAD Authenticated</span>}
            </div>
            <p className="card-desc">Sandboxed vector artwork preview and carrier telemetry.</p>

            {encResult ? (
              <>
                <div className="metrics-row" style={{ marginTop: 0 }}>
                  <div className="metric">
                    <div className="metric-lbl">Ciphertext</div>
                    <div className="metric-val">{formatSize(encResult.token_bytes)}</div>
                  </div>
                  <div className="metric">
                    <div className="metric-lbl">Carrier ({encResult.output_format?.toUpperCase() || 'SVG'})</div>
                    <div className="metric-val">{formatSize(encResult.svg_size)}</div>
                  </div>
                  <div className="metric">
                    <div className="metric-lbl">Nodes</div>
                    <div className="metric-val">{encResult.element_count.toLocaleString()}</div>
                  </div>
                </div>

                <iframe
                  title="StegoVECTOR Sandboxed SVG Preview"
                  className="preview-frame"
                  sandbox=""
                  srcDoc={buildPreviewDoc(encResult.preview_svg || encResult.svg_content)}
                />

                {encResult.is_truncated_preview && (
                  <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginBottom: '0.75rem' }}>
                    Preview sampled for responsiveness. Full {formatSize(encResult.svg_size)} carrier ready for download.
                  </div>
                )}

                <button className="btn btn-primary" style={{ width: '100%' }} onClick={downloadSvg}>
                  Download {encResult.output_format === 'svgz' ? 'secure_art.svgz' : 'secure_art.svg'}
                </button>
              </>
            ) : (
              <div className="empty-state">
                <div className="empty-state-title">No Carrier Generated</div>
                <div style={{ fontSize: '0.78rem' }}>Upload a payload and click Encrypt to render the vector carrier.</div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: DECODER */}
      {activeTab === 'extract' && (
        <div className="workspace-grid">
          <div className="stack">
            <div className="card">
              <div className="card-head">
                <h2 className="card-title">1. Stego Carrier (.svg / .svgz)</h2>
                {decFile && <span className="ext-badge">{formatSize(decFile.size)}</span>}
              </div>
              <p className="card-desc">Upload any StegoVECTOR carrier file to extract and verify its payload.</p>

              <div
                className={`dropzone ${decDragOver ? 'drag-over' : ''} ${decFile ? 'has-file' : ''}`}
                onDragOver={(e) => { e.preventDefault(); setDecDragOver(true); }}
                onDragLeave={() => setDecDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDecDragOver(false);
                  const f = e.dataTransfer.files?.[0];
                  if (f) { setDecFile(f); setDecResult(null); }
                }}
                onClick={() => decInputRef.current?.click()}
              >
                <input
                  ref={decInputRef}
                  type="file"
                  accept=".svg,.svgz"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    if (e.target.files?.[0]) { setDecFile(e.target.files[0]); setDecResult(null); }
                  }}
                />
                {decFile ? (
                  <div className="file-row" onClick={(e) => e.stopPropagation()}>
                    <div className="file-meta">
                      <span className="ext-badge">{decFile.name.toLowerCase().endsWith('.svgz') ? 'SVGZ' : 'SVG'}</span>
                      <div>
                        <div className="file-name" title={decFile.name}>{decFile.name}</div>
                        <div className="file-size">{formatSize(decFile.size)}</div>
                      </div>
                    </div>
                    <button type="button" className="btn-icon" onClick={() => { setDecFile(null); setDecResult(null); }}>✕</button>
                  </div>
                ) : (
                  <>
                    <div className="dropzone-main"><strong>Click to browse</strong> or drag and drop .svg / .svgz</div>
                    <div className="dropzone-hint">Supports both v2 AEAD and legacy v1 carriers</div>
                  </>
                )}
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">2. Decryption Passphrase</h2>
              <p className="card-desc">Must match the passphrase used during encoding.</p>

              <div className="field">
                <input
                  type="text"
                  className="input code-mono"
                  placeholder="Enter secret passphrase"
                  value={decKey}
                  onChange={(e) => setDecKey(e.target.value)}
                />
              </div>

              <button
                className="btn btn-primary"
                style={{ width: '100%' }}
                onClick={handleDecode}
                disabled={decLoading || !decFile || !decKey.trim()}
              >
                {decLoading ? 'Verifying & Decrypting...' : 'Authenticate & Decrypt'}
              </button>
            </div>
          </div>

          <div className="card">
            <div className="card-head">
              <h2 className="card-title">Verification &amp; Recovery</h2>
              {decResult && <span className="badge-ok">INTEGRITY VERIFIED</span>}
            </div>
            <p className="card-desc">Cryptographic authentication status and recovered binary output.</p>

            {decResult ? (
              <>
                <div className="kv-list">
                  <div className="kv-item">
                    <div>
                      <div className="kv-label">Cipher Suite</div>
                      <div className="kv-val code-mono">{decResult.crypto_version || 'chacha20-poly1305'}</div>
                    </div>
                    <span className="badge-ok">MATCH</span>
                  </div>
                  <div className="kv-item">
                    <div>
                      <div className="kv-label">Recovered Filename</div>
                      <div className="kv-val">{decResult.filename}</div>
                    </div>
                    <span className="ext-badge">{(decResult.extension || '.bin').replace('.', '').toUpperCase()}</span>
                  </div>
                  <div className="kv-item">
                    <div>
                      <div className="kv-label">Format &amp; Size</div>
                      <div className="kv-val">{decResult.format_description} • {formatSize(decResult.plaintext_bytes)}</div>
                    </div>
                  </div>
                </div>

                {(isAudio || isVideo) && decResult.download_url && (
                  <div className="media-box">
                    <div className="kv-label">In-Browser Media Verification</div>
                    {isAudio && <audio controls src={decResult.download_url} />}
                    {isVideo && <video controls src={decResult.download_url} style={{ maxHeight: '220px' }} />}
                  </div>
                )}

                <button className="btn btn-primary" style={{ width: '100%' }} onClick={downloadDecrypted}>
                  Download {decResult.filename}
                </button>
              </>
            ) : (
              <div className="empty-state">
                <div className="empty-state-title">Decryption Engine Idle</div>
                <div style={{ fontSize: '0.78rem' }}>Upload a carrier and enter your passphrase to verify and extract.</div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: VECTOR ANALYZER */}
      {activeTab === 'inspect' && (
        <div className="card">
          <div className="card-head">
            <h2 className="card-title">Vector Steganographic Inspector</h2>
            {inspectResult && <span className="badge-ok">Entropy {inspectResult.entropy_ratio}%</span>}
          </div>
          <p className="card-desc">Inspect coordinate modulus density, Shannon entropy, and steganographic capacity of any .svg or .svgz file.</p>

          <div
            className={`dropzone ${inspectDragOver ? 'drag-over' : ''} ${inspectFile ? 'has-file' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setInspectDragOver(true); }}
            onDragLeave={() => setInspectDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setInspectDragOver(false);
              processInspectFile(e.dataTransfer.files?.[0]);
            }}
            onClick={() => inspectInputRef.current?.click()}
          >
            <input
              ref={inspectInputRef}
              type="file"
              accept=".svg,.svgz"
              style={{ display: 'none' }}
              onChange={(e) => processInspectFile(e.target.files?.[0])}
            />
            {inspectFile ? (
              <div className="file-row" onClick={(e) => e.stopPropagation()}>
                <div className="file-meta">
                  <span className="ext-badge">{inspectFile.name.toLowerCase().endsWith('.svgz') ? 'SVGZ' : 'SVG'}</span>
                  <div>
                    <div className="file-name">{inspectFile.name}</div>
                    <div className="file-size">{formatSize(inspectFile.size)}</div>
                  </div>
                </div>
                <button type="button" className="btn-icon" onClick={() => { setInspectFile(null); setInspectResult(null); }}>✕</button>
              </div>
            ) : (
              <>
                <div className="dropzone-main"><strong>{inspectLoading ? 'Analyzing...' : 'Click to browse'}</strong> or drop an .svg / .svgz file</div>
                <div className="dropzone-hint">Computes Shannon entropy across integer coordinate residues</div>
              </>
            )}
          </div>

          {inspectResult && (
            <div className="metrics-row">
              <div className="metric">
                <div className="metric-lbl">Shannon Entropy</div>
                <div className="metric-val">{inspectResult.shannon_entropy} / {inspectResult.max_entropy} bits</div>
                <div className="bar-bg">
                  <div className="bar-fill" style={{ width: `${Math.min(100, inspectResult.entropy_ratio)}%` }} />
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
                  {inspectResult.entropy_ratio > 85 ? 'Uniform / Encrypted distribution' : 'Structured / Low entropy'}
                </div>
              </div>

              <div className="metric">
                <div className="metric-lbl">Coordinate Modulus</div>
                <div className="metric-val">2^{inspectResult.bits_per_coord} ({1 << inspectResult.bits_per_coord})</div>
                <div className="bar-bg">
                  <div className="bar-fill bar-fill-indigo" style={{ width: `${(inspectResult.bits_per_coord / 8) * 100}%` }} />
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
                  {inspectResult.bits_per_coord} bits per coordinate
                </div>
              </div>

              <div className="metric">
                <div className="metric-lbl">Total Stego Capacity</div>
                <div className="metric-val">{formatSize(inspectResult.capacity_bytes)}</div>
                <div className="bar-bg">
                  <div className="bar-fill" style={{ width: '100%' }} />
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>
                  {inspectResult.element_count.toLocaleString()} geometric nodes
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
