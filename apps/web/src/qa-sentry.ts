import "./style.css";
import { sendQASentryTest } from "./telemetry";

const button = document.querySelector<HTMLButtonElement>("#send-sentry-test")!;
const status = document.querySelector<HTMLParagraphElement>("#sentry-test-status")!;

if (import.meta.env.VITE_SENTRY_DSN) {
  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "送信しています…";
    try {
      const eventID = await sendQASentryTest();
      status.textContent = `Sentry がイベントを受理しました。イベント ID ${eventID}`;
    } catch {
      status.textContent = "Sentry の受理を確認できませんでした。通信やブラウザーの設定を確認して再試行してください。";
    } finally {
      button.disabled = false;
    }
  });
} else {
  status.textContent = "QA の Sentry DSN が設定されていません。";
}
