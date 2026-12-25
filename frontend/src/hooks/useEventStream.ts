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
    let watchdogTimer: number | undefined;
    let lastMessageAt = Date.now();

    const connect = () => {
      if (closed) return;
      lastMessageAt = Date.now();
      ws = new WebSocket(getWsUrl());
      ws.onopen = () => {
        lastMessageAt = Date.now();
      };
      ws.onmessage = (ev) => {
        lastMessageAt = Date.now();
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
      ws.onerror = () => {
        ws?.close();
      };
      ws.onclose = () => {
        if (!closed) {
          retryTimer = window.setTimeout(connect, 2000);
        }
      };
    };

    connect();
    watchdogTimer = window.setInterval(() => {
      if (!closed && ws && ws.readyState === WebSocket.OPEN && Date.now() - lastMessageAt > 6000) {
        ws.close();
      }
    }, 2000);
    return () => {
      closed = true;
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
      if (watchdogTimer !== undefined) window.clearInterval(watchdogTimer);
      ws?.close();
    };
  }, []);
}
