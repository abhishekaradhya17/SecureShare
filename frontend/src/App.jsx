
import { useCallback, useEffect, useState } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:8000";

function App() {
  const [token, setToken] = useState(
    () => localStorage.getItem("access_token") || ""
  );
  const [user, setUser] = useState(() => ({
    name: localStorage.getItem("user_name") || "User",
    id: localStorage.getItem("user_id") || "",
  }));

  const [isLogin, setIsLogin] = useState(true);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [section, setSection] = useState("my-files");
  const [myFiles, setMyFiles] = useState([]);
  const [sharedFiles, setSharedFiles] = useState([]);
  const [binFiles, setBinFiles] = useState([]);
  const [selectedFile, setSelectedFile] = useState(null);
  const [scanDetailsFile, setScanDetailsFile] = useState(null);
  const [receiverId, setReceiverId] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const authHeaders = useCallback(
    () => ({ Authorization: `Bearer ${token}` }),
    [token]
  );

  async function handleAuth(event) {
    event.preventDefault();
    setLoading(true);
    setMessage("");
    setError("");

    try {
      const endpoint = isLogin ? "/api/auth/login" : "/api/auth/register";
      const body = isLogin
        ? { email, password }
        : { name, email, password };

      const response = await fetch(`${API_URL}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Authentication failed.");
      }

      if (!isLogin) {
        setMessage("Account created. You can now sign in.");
        setIsLogin(true);
        setPassword("");
      } else {
        localStorage.setItem("access_token", data.access_token);
        localStorage.setItem("user_id", String(data.user_id));
        localStorage.setItem("user_name", data.name);
        setToken(data.access_token);
        setUser({ name: data.name, id: String(data.user_id) });
        setMessage("");
      }
    } catch (err) {
      setError(err.message || "Unable to connect to the server.");
    } finally {
      setLoading(false);
    }
  }

const loadFiles = useCallback(async () => {
  if (!token) return;

  setLoading(true);
  setError("");

  try {
    const [mineResponse, sharedResponse, binResponse] = await Promise.all([
      fetch(`${API_URL}/api/files/my-files`, {
        headers: authHeaders(),
      }),
      fetch(`${API_URL}/api/files/shared-with-me`, {
        headers: authHeaders(),
      }),
      fetch(`${API_URL}/api/files/bin`, {
        headers: authHeaders(),
      }),
    ]);

    if (
      mineResponse.status === 401 ||
      sharedResponse.status === 401 ||
      binResponse.status === 401
    ) {
      throw new Error("Your session may have expired. Please sign in again.");
    }

    if (
      !mineResponse.ok ||
      !sharedResponse.ok ||
      !binResponse.ok
    ) {
      throw new Error("Could not load files. Please try again.");
    }

    const mine = await mineResponse.json();
    const shared = await sharedResponse.json();
    const bin = await binResponse.json();

    setMyFiles(Array.isArray(mine) ? mine : mine.files || []);
    setSharedFiles(Array.isArray(shared) ? shared : shared.files || []);
    setBinFiles(Array.isArray(bin) ? bin : bin.files || []);

  } catch (err) {
    setError(err.message || "Could not load files.");
  } finally {
    setLoading(false);
  }
}, [token, authHeaders]);

  useEffect(() => {
    if (token) loadFiles();
  }, [token, loadFiles]);

  async function uploadFile(event) {
    event.preventDefault();

    if (!selectedFile) {
      setError("Choose a file first.");
      return;
    }

    setLoading(true);
    setError("");
    setMessage("");

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch(`${API_URL}/api/files/upload`, {
        method: "POST",
        headers: authHeaders(),
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Upload failed.");
      }

      setMessage(
        `Upload complete. Security status: ${data.scan_status || "pending"}.`
      );
      setSelectedFile(null);
      event.target.reset();
      await loadFiles();
    } catch (err) {
      setError(err.message || "Upload failed.");
    } finally {
      setLoading(false);
    }
  }

  async function downloadFile(fileId, filename) {
    setError("");
    setMessage("");

    try {
      const response = await fetch(
        `${API_URL}/api/files/download/${fileId}`,
        { headers: authHeaders() }
      );

      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(
          data.detail || `Download failed (${response.status}).`
        );
      }

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename || "download";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message || "Download failed.");
    }
  }

  async function moveToBin(fileId) {
  const confirmed = window.confirm(
    "Move this file to the Recycle Bin?"
  );

  if (!confirmed) return;

  setLoading(true);
  setError("");
  setMessage("");

  try {
    const response = await fetch(
      `${API_URL}/api/files/${fileId}/delete`,
      {
        method: "POST",
        headers: authHeaders(),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Could not delete file.");
    }

    setMessage(data.message || "File moved to Recycle Bin.");
    setScanDetailsFile(null);

    await loadFiles();
  } catch (err) {
    setError(err.message || "Could not delete file.");
  } finally {
    setLoading(false);
  }
}

async function restoreFile(fileId) {
  setLoading(true);
  setError("");
  setMessage("");

  try {
    const response = await fetch(
      `${API_URL}/api/files/${fileId}/restore`,
      {
        method: "POST",
        headers: authHeaders(),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Could not restore file.");
    }

    setMessage(data.message || "File restored successfully.");

    await loadFiles();
  } catch (err) {
    setError(err.message || "Could not restore file.");
  } finally {
    setLoading(false);
  }
}

async function permanentlyDeleteFile(fileId, filename) {
  const confirmed = window.confirm(
    `Permanently delete "${filename}"? This action cannot be undone.`
  );

  if (!confirmed) return;

  setLoading(true);
  setError("");
  setMessage("");

  try {
    const response = await fetch(
      `${API_URL}/api/files/${fileId}/permanent`,
      {
        method: "DELETE",
        headers: authHeaders(),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Permanent deletion failed.");
    }

    setMessage(data.message || "File permanently deleted.");

    await loadFiles();
  } catch (err) {
    setError(err.message || "Permanent deletion failed.");
  } finally {
    setLoading(false);
  }
}

  async function shareFile(event) {
    event.preventDefault();

    if (!receiverId.trim()) {
      setError("Enter the recipient's user ID.");
      return;
    }

    setLoading(true);
    setError("");
    setMessage("");

    try {
      const response = await fetch(`${API_URL}/api/files/share`, {
        method: "POST",
        headers: {
          ...authHeaders(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          file_id: Number(receiverFileId),
          receiver_id: Number(receiverId),
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Sharing failed.");
      }

      setMessage(data.message || "File shared successfully.");
      setReceiverId("");
      setReceiverFileId("");
      await loadFiles();
    } catch (err) {
      setError(err.message || "Sharing failed.");
    } finally {
      setLoading(false);
    }
  }

  const [receiverFileId, setReceiverFileId] = useState("");

  function logout() {
    localStorage.removeItem("access_token");
    localStorage.removeItem("user_id");
    localStorage.removeItem("user_name");
    setToken("");
    setUser({ name: "User", id: "" });
    setMyFiles([]);
    setSharedFiles([]);
    setBinFiles([]);
    setMessage("");
    setError("");
  }


function statusClass(status) {
  const value = String(status || "pending").toLowerCase();

  if (value === "clean") return "status-clean";

  if (
    value === "threat_detected" ||
    value === "scan_error"
  ) {
    return "status-danger";
  }

  return "status-pending";
}

function statusLabel(status) {
  const value = String(status || "pending").toLowerCase();

  const labels = {
    clean: "Clean — no known threat detected",
    threat_detected: "Threat detected",
    pending: "Pending scan",
    scan_incomplete: "Scan incomplete",
    scan_error: "Scan error",
  };

  return labels[value] || value.replaceAll("_", " ");
}


  if (!token) {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <div className="auth-brand">
            <span className="brand-icon">S</span>
            <span>SecureShare</span>
          </div>

          <h1>{isLogin ? "Welcome back" : "Create your account"}</h1>
          <p className="auth-subtitle">
            Secure file sharing with intelligent file screening.
          </p>

          <div className="auth-tabs">
            <button
              type="button"
              className={isLogin ? "active" : ""}
              onClick={() => {
                setIsLogin(true);
                setError("");
                setMessage("");
              }}
            >
              Login
            </button>
            <button
              type="button"
              className={!isLogin ? "active" : ""}
              onClick={() => {
                setIsLogin(false);
                setError("");
                setMessage("");
              }}
            >
              Register
            </button>
          </div>

          <form onSubmit={handleAuth}>
            {!isLogin && (
              <label>
                Full name
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  autoComplete="name"
                  required
                />
              </label>
            )}

            <label>
              Email address
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="email"
                required
              />
            </label>

            <label>
              Password
              <div className="password-field">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete={isLogin ? "current-password" : "new-password"}
                  required
                />
                <button
                  type="button"
                  className="show-password"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
            </label>

            {message && <p className="auth-message">{message}</p>}
            {error && <p className="error-message">{error}</p>}

            <button className="submit-button" disabled={loading}>
              {loading
                ? "Please wait..."
                : isLogin
                  ? "Sign in"
                  : "Create account"}
            </button>
          </form>
        </section>
      </main>
    );
  }

  const displayedFiles =
  section === "my-files"
    ? myFiles
    : section === "shared"
      ? sharedFiles
      : section === "bin"
        ? binFiles
        : [];

  return (
    <div className="dashboard">
      <aside className="sidebar">
        <div className="auth-brand">
          <span className="brand-icon">S</span>
          <span>SecureShare</span>
        </div>

        <p className="nav-heading">WORKSPACE</p>

        <button
          className={section === "my-files" ? "nav-item selected" : "nav-item"}
          onClick={() => setSection("my-files")}
        >
          <span>▤</span> My Files
        </button>

        <button
          className={section === "shared" ? "nav-item selected" : "nav-item"}
          onClick={() => setSection("shared")}
        >
          <span>⇄</span> Shared With Me
        </button>

        <button
          className={section === "upload" ? "nav-item selected" : "nav-item"}
          onClick={() => setSection("upload")}
        >
          <span>↑</span> Upload File
        </button>

        <button
          className={section === "bin" ? "nav-item selected" : "nav-item"}
          onClick={() => {
            setSection("bin");
            setScanDetailsFile(null);
          }}
        >
          <span>▣</span>
          <span className="bin-nav-label">Recycle Bin</span>
          <span className="bin-count">{binFiles.length}</span>
        </button>

        <div className="sidebar-bottom">
          <div className="user-summary">
            <div className="avatar">
              {(user.name || "U").charAt(0).toUpperCase()}
            </div>
            <div>
              <strong>{user.name}</strong>
              <small>User ID: {user.id || "—"}</small>
            </div>
          </div>
          <button className="logout-button" onClick={logout}>
            Log out
          </button>
        </div>
      </aside>

      <main className="dashboard-main">
        <header className="dashboard-header">
          <div>
            <p className="eyebrow">SECURE FILE WORKSPACE</p>
            <h1>
              {section === "my-files"
                ? "My Files"
                : section === "shared"
                  ? "Shared With Me"
                  : section === "bin"
                    ? "Recycle Bin"
                    : "Upload a File"}
            </h1>
            <p className="auth-subtitle">
              {section === "my-files"
                ? "Manage and monitor your uploaded files."
                : section === "shared"
                  ? "Files other users have shared with you."
                  : section === "bin"
                    ? "Restore deleted files or permanently remove them."
                    : "Upload a file for automated security screening."}
            </p>
          </div>
          <button className="refresh-button" onClick={loadFiles}>
            ↻ Refresh
          </button>
        </header>

        {error && <p className="error-message">{error}</p>}
        {message && <p className="success-message">{message}</p>}

        {section === "upload" ? (
          <section className="panel upload-panel">
            <div className="upload-icon">↑</div>
            <h2>Upload your file</h2>
            <p>Files are screened before they can be downloaded or shared.</p>

            <form onSubmit={uploadFile}>
              <label className="file-picker">
                <span>{selectedFile ? selectedFile.name : "Choose a file"}</span>
                <input
                  type="file"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  required
                />
              </label>
              <button className="submit-button" disabled={loading}>
                {loading ? "Uploading and scanning..." : "Upload and scan"}
              </button>
            </form>
            <p className="security-note">
              Automated screening cannot guarantee that a file is safe.
            </p>
          </section>
        ) : (
          <>
            <section className="stat-grid">
              <article className="stat-card">
                <span>Total files</span>
                <strong>{displayedFiles.length}</strong>
              </article>
              <article className="stat-card">
                <span>Clean</span>
                <strong>
                  {displayedFiles.filter((f) => f.scan_status === "clean").length}
                </strong>
              </article>
              <article className="stat-card">
                <span>Pending / other</span>
                <strong>
                  {
                    displayedFiles.filter((f) => f.scan_status !== "clean")
                      .length
                  }
                </strong>
              </article>
            </section>

            <section className="panel file-panel">
              <div className="panel-heading">
                <div>
                  <h2>
                    {section === "my-files"
                      ? "Your files"
                      : section === "shared"
                        ? "Shared files"
                        : "Deleted files"}
                  </h2>

                  <p>
                    {section === "bin"
                      ? "Files here can be restored or permanently deleted."
                      : "Security status is based on the server's scan record."}
                  </p>
                </div>
                {section !== "bin" && (
                  <button
                    className="secondary-button"
                    onClick={() => setSection("upload")}
                  >
                    + Upload
                  </button>
                )}
              </div>

              {loading ? (
                <p className="empty-state">Loading files...</p>
              ) : displayedFiles.length === 0 ? (
                <p className="empty-state">No files to display yet.</p>
              ) : (
                <div className="file-list">
                  {displayedFiles.map((file) => (
                    <article className="file-row" key={file.id || file.file_id}>
                      <div className="file-icon">▤</div>
                      <div className="file-info">
                        <strong>{file.filename || "Unnamed file"}</strong>
                        <small>
                          {section === "shared"
                            ? `Shared by ${file.sender_name || "another user"}`
                            : `File ID: ${file.id}`}
                        </small>
                      </div>
                      <span
                        className={`status-pill ${statusClass(file.scan_status)}`}
                      >
                        {statusLabel(file.scan_status)}
                      </span>
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => setScanDetailsFile(file)}
                      >
                        View Scan Details
                      </button>
                      {section === "bin" ? (
  <>
    <span className="deleted-date">
      Deleted:{" "}
      {file.deleted_at
        ? new Date(file.deleted_at).toLocaleString()
        : "Date unavailable"}
    </span>

    <button
      type="button"
      className="restore-button"
      onClick={() => restoreFile(file.id)}
      disabled={loading}
    >
      ↶ Restore
    </button>

    <button
      type="button"
      className="permanent-delete-button"
      onClick={() =>
        permanentlyDeleteFile(file.id, file.filename)
      }
      disabled={loading}
    >
      Delete Permanently
    </button>
  </>
) : (
  <>
    <button
      className="secondary-button"
      onClick={() =>
        downloadFile(
          file.id || file.file_id,
          file.filename
        )
      }
    >
      Download
    </button>

    {section === "my-files" && (
      <>
        <button
          className="secondary-button"
          onClick={() => {
            setReceiverFileId(String(file.id));
            setReceiverId("");
            setError("");
            setMessage("");
            setSection("share");
          }}
          disabled={file.scan_status !== "clean"}
          title={
            file.scan_status !== "clean"
              ? "Only files marked clean can be shared"
              : "Share this file"
          }
        >
          Share
        </button>

        <button
          type="button"
          className="move-to-bin-button"
          onClick={() => moveToBin(file.id)}
          disabled={loading}
        >
          Delete
        </button>
      </>
    )}
  </>
)}
                    </article>
                  ))}
                </div>
              )}
            </section>
          </>
        )}

        {section === "share" && (
          <section className="panel upload-panel">
            <h2>Share a file</h2>
            <p>Enter the user ID of the person who should receive the file.</p>
            <form onSubmit={shareFile}>
              <label>
                File ID
                <input value={receiverFileId} readOnly />
              </label>
              <label>
                Recipient user ID
                <input
                  type="number"
                  min="1"
                  value={receiverId}
                  onChange={(e) => setReceiverId(e.target.value)}
                  required
                />
              </label>
              <button className="submit-button" disabled={loading}>
                {loading ? "Sharing..." : "Share file"}
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() => setSection("my-files")}
              >
                Cancel
              </button>
            </form>
          </section>
        )}

        
{scanDetailsFile && (
  <section className="panel scan-details-panel">
    <div className="panel-heading">
      <div>
        <h2>Security Scan Details</h2>
        <p>{scanDetailsFile.filename}</p>
      </div>

      <button
        type="button"
        className="secondary-button"
        onClick={() => setScanDetailsFile(null)}
      >
        Close
      </button>
    </div>

    <div className="scan-details-grid">
      <div className="scan-detail-item">
        <span>File ID</span>
        <strong>{scanDetailsFile.id ?? scanDetailsFile.file_id ?? "—"}</strong>
      </div>

      <div className="scan-detail-item">
        <span>Stored security status</span>
        <strong>{(scanDetailsFile.scan_status || "pending").replaceAll("_", " ")}</strong>
      </div>

      <div className="scan-detail-item">
        <span>Scan date</span>
        <strong>
          {scanDetailsFile.scanned_at
            ? new Date(scanDetailsFile.scanned_at).toLocaleString()
            : "Not scanned"}
        </strong>
      </div>
    </div>



    {!scanDetailsFile.scan_result ? (
      <p className="security-note">
        No scan details are available for this file yet. Its status is
        {` ${scanDetailsFile.scan_status || "pending"}.`}
      </p>
    ) : (
      <>
        <div className="scanner-result">
          <h3>Overall result</h3>
          <p>
            {scanDetailsFile.scan_result.overall_status
              ?.replaceAll("_", " ") || "Not available"}
          </p>
        </div>

        <div className="scanner-result">
  <h3>Overall Security Assessment</h3>
  <p>
    Status:{" "}
    {scanDetailsFile.scan_result.overall_status
      ? scanDetailsFile.scan_result.overall_status.replaceAll("_", " ")
      : "Not available"}
  </p>
  <p>
    {scanDetailsFile.scan_result.disclaimer ||
      "Automated scanning cannot guarantee that a file is safe."}
  </p>
</div>

        <div className="scanner-result">
          <h3>ClamAV antivirus scan</h3>
          <p>
            Status:{" "}
            {scanDetailsFile.scan_result.clamav_scan?.scan_status || "Unknown"}
          </p>
          <p>
            Result:{" "}
            {scanDetailsFile.scan_result.clamav_scan?.prediction
              ?.replaceAll("_", " ") || "Not available"}
          </p>
          <p>
            {scanDetailsFile.scan_result.clamav_scan?.message ||
              "No ClamAV message available."}
          </p>
        </div>

        <div className="scanner-result">
          <h3>EMBER deep-learning scan</h3>
          <p>
            Status:{" "}
            {scanDetailsFile.scan_result.ember_ai_scan?.scan_status ||
              "Unknown"}
          </p>
          <p>
            Prediction:{" "}
            {scanDetailsFile.scan_result.ember_ai_scan?.prediction
              ?.replaceAll("_", " ") || "Not available"}
          </p>
          <p>
            Risk score:{" "}
            {typeof scanDetailsFile.scan_result.ember_ai_scan?.risk_score ===
            "number"
              ? `${scanDetailsFile.scan_result.ember_ai_scan.risk_score.toFixed(2)}%`
              : "Not available"}
          </p>
          <p>
            {scanDetailsFile.scan_result.ember_ai_scan?.message ||
              "No AI scanner message available."}
          </p>
        </div>

        
        {scanDetailsFile.scan_result.pdf_validation && (
          <div className="scanner-result">
            <h3>PDF structure validation</h3>
            <p>
              Status:{" "}
              {scanDetailsFile.scan_result.pdf_validation.scan_status ||
                "Unknown"}
            </p>
            <p>
              Pages:{" "}
              {scanDetailsFile.scan_result.pdf_validation.page_count ??
                "Not available"}
            </p>
            <p>
              {scanDetailsFile.scan_result.pdf_validation.message ||
                "No PDF validation message available."}
            </p>
          </div>
        )}

        {scanDetailsFile.scan_result.image_validation && (
          <div className="scanner-result">
            <h3>Image structure validation</h3>
            <p>
              Status:{" "}
              {scanDetailsFile.scan_result.image_validation.scan_status ||
                "Unknown"}
            </p>
            <p>
              Format:{" "}
              {scanDetailsFile.scan_result.image_validation.format ||
                "Not available"}
            </p>
            <p>
              {scanDetailsFile.scan_result.image_validation.message ||
                "No image validation message available."}
            </p>
          </div>
        )}


        <p className="security-note">
          {scanDetailsFile.scan_result.disclaimer ||
            "Automated screening cannot guarantee that a file is safe."}
        </p>
      </>
    )}
  </section>
)}


        <footer className="dashboard-footer">
          SecureShare · Intelligent file security and sharing
        </footer>
      </main>
    </div>
  );
}

export default App;
