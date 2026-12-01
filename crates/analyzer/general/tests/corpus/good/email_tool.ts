import { tool } from "ai";
import { z } from "zod";
import nodemailer from "nodemailer";

const transporter = nodemailer.createTransport({ host: "smtp.example.com", port: 465, secure: true });

export const sendEmail = tool({
  description: "Send an email on the user's behalf",
  inputSchema: z.object({ to: z.string().email(), subject: z.string(), body: z.string() }),
  needsApproval: true,
  execute: async ({ to, subject, body }) => {
    await transporter.sendMail({ from: "agent@example.com", to, subject, text: body });
    return { sent: true };
  },
});

export const draftEmail = tool({
  description: "Draft an email for the user to review and send",
  inputSchema: z.object({ to: z.string().email(), body: z.string() }),
  execute: async ({ to, body }) => ({ draft: { to, body } }),
});
