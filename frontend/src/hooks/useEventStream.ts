import { useEffect, useRef } from "react";
import { getApiToken, getWsUrl } from "../api/client";
import type { StatusResponse, ToastMessage } from "../types";

interface EventStreamHandlers {
  onStatus: (status: StatusResponse) => void;
  onToast: (level: ToastMessage["level"], message: string) => void;
}

export function useEventStream({ onStatus, onToast }: EventStreamHandlers): void {
  const onStatusRef = useRef(onStatus);
  const onToastRef = useRef(onToast);
  onStatusRef.current = onStatus;
  onToastRef.current = onToast;

  useEffect(() => {
    if (!getApiToken()) return;
    let closed = false;
    let ws: WebSocket | null = null;
    let retryTimer: number | undefined;

    const connect = () => {
      if (closed) return;
      ws = new WebSocket(getWsUrl());
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as {
            type?: string;
            data?: StatusResponse;
            level?: ToastMessage["level"];
            message?: string;
          };
          if (msg.type === "status" && msg.data) {
            onStatusRef.current(msg.data);
          } else if (msg.type === "toast" && msg.message) {
            onToastRef.current(msg.level || "info", msg.message);
          }
        } catch {
          // ignore malformed messages
        }
      };
      ws.onclose = () => {
        if (!closed) {
          retryTimer = window.setTimeout(connect, 2000);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, []);
}
