import { useState } from "react";
import { apiFetch } from "../../services/api";

export default function FileUpload({ onUploadSuccess }) {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function handleUpload(event) {
    event.preventDefault();

    if (!file) {
      setError("Please select a file first.");
      return;
    }

    setLoading(true);
    setMessage("");
    setError("");

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await apiFetch(
        "/api/v1/samples/upload",
        {
          method: "POST",
          body: formData,
        }
      );

      const data = await response
        .json()
        .catch(() => ({}));

      /*
       * ==================================================
       * NORMAL UPLOAD
       * ==================================================
       */

      if (response.ok) {
        if (!data.sample) {
          throw new Error(
            "Upload succeeded, but the backend did not return sample information."
          );
        }

        setMessage(
          "File uploaded successfully."
        );

        setError("");
        setFile(null);

        event.target.reset();

        if (onUploadSuccess) {
          onUploadSuccess(data.sample);
        }

        return;
      }

      /*
       * ==================================================
       * EXISTING SAMPLE
       * ==================================================
       *
       * The backend may report that this exact file
       * already exists.
       *
       * We want to reuse that sample instead of treating
       * it as a fatal upload error.
       */

      const detail = data?.detail;

      const detailMessage =
        typeof detail === "string"
          ? detail
          : detail?.message ||
            data?.message ||
            "";

      const isExistingSample =
        response.status === 409 ||
        detailMessage
          .toLowerCase()
          .includes("sample already exists") ||
        detailMessage
          .toLowerCase()
          .includes("already exists");

      if (isExistingSample) {
        /*
         * Depending on the backend implementation,
         * the existing sample may be returned directly
         * as `data.sample`, `data.existing_sample`,
         * or inside `detail`.
         */

        const existingSample =
          data?.sample ||
          data?.existing_sample ||
          (typeof detail === "object"
            ? detail.sample ||
              detail.existing_sample
            : null);

        /*
         * If the backend gives us the existing sample,
         * immediately use it.
         */

        if (existingSample?.id) {
          setMessage(
            "Sample already exists. Using the existing sample."
          );

          setError("");
          setFile(null);

          event.target.reset();

          if (onUploadSuccess) {
            onUploadSuccess(existingSample);
          }

          return;
        }

        /*
         * If the backend only tells us that the sample
         * exists but does NOT return its record, show a
         * useful error instead of pretending we have it.
         */

        throw new Error(
          "Sample already exists, but the backend did not return its sample ID."
        );
      }

      /*
       * ==================================================
       * OTHER SERVER ERRORS
       * ==================================================
       */

      throw new Error(
        detailMessage || "Upload failed."
      );
    } catch (err) {
      setMessage("");
      setError(
        err.message ||
          "An unexpected error occurred."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="upload-section">
      <h2>Upload Sample</h2>

      <p>
        Upload a file for analysis. Only use files
        you are authorized to analyze, and handle
        potentially malicious samples safely.
      </p>

      <form onSubmit={handleUpload}>
        <input
          type="file"
          onChange={(event) => {
            setFile(
              event.target.files?.[0] || null
            );

            setMessage("");
            setError("");
          }}
        />

        {file && (
          <p className="selected-file">
            Selected: {file.name} (
            {file.size.toLocaleString()} bytes)
          </p>
        )}

        <button
          type="submit"
          disabled={!file || loading}
        >
          {loading
            ? "Uploading..."
            : "Upload Sample"}
        </button>
      </form>

      {message && (
        <p className="success-message">
          {message}
        </p>
      )}

      {error && (
        <p className="error-message">
          {error}
        </p>
      )}
    </section>
  );
}