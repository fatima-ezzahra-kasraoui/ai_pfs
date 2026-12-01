import { zodResolver } from "@hookform/resolvers/zod";
import { Eye, EyeOff, LoaderCircle, TriangleAlert } from "lucide-react";
import { useEffect, useId, useState, type KeyboardEvent } from "react";
import { useForm } from "react-hook-form";
import { BrandMark } from "./BrandMark";
import { loginSchema, type LoginValues } from "./loginSchema";

export type LoginFailure = "invalid" | "rate_limited" | "unavailable";
const MESSAGE: Record<LoginFailure, string> = {
  invalid: "Invalid username or password.",
  rate_limited: "Too many attempts. Please wait a moment before trying again.",
  unavailable: "Sign-in is temporarily unavailable. Please try again shortly.",
};

interface Props {
  /** Doit rejeter avec un `LoginFailure` ; l'authentification réelle reste dans AuthContext. */
  onSubmit: (values: LoginValues) => Promise<void>;
  failure: LoginFailure | null;
}

export function LoginForm({ onSubmit, failure }: Props) {
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const uid = useId();
  const { register, handleSubmit, setValue, setFocus, formState: { errors, isSubmitting } } = useForm<LoginValues>({ resolver: zodResolver(loginSchema) });
  useEffect(() => {
    if (failure === "invalid") {
      setValue("password", ""); // ne jamais conserver un mot de passe refusé
      setFocus("password");
    }
  }, [failure, setValue, setFocus]);
  const trackCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));

  return (
    <form className="lg-form" onSubmit={handleSubmit(onSubmit)} noValidate aria-label="Sign in" aria-busy={isSubmitting}>
      <span className="lg-formlogo"><BrandMark size={40} /></span>
      <h2 id={`${uid}-h`}>Welcome back</h2>
      <p className="lg-sub">Sign in to your security workspace</p>

      {failure && (
        <div role="alert" className="lg-alert"><TriangleAlert aria-hidden="true" size={16} /><span>{MESSAGE[failure]}</span></div>
      )}

      <div className="lg-field">
        <label htmlFor={`${uid}-u`}>Username</label>
        <input id={`${uid}-u`} autoFocus autoComplete="username" autoCapitalize="none" spellCheck={false} disabled={isSubmitting} aria-invalid={!!errors.username} aria-describedby={errors.username ? `${uid}-ue` : undefined} {...register("username")} />
        {errors.username && <p id={`${uid}-ue`} role="alert" className="lg-error">{errors.username.message}</p>}
      </div>

      <div className="lg-field">
        <label htmlFor={`${uid}-p`}>Password</label>
        <div className="lg-pw">
          <input id={`${uid}-p`} type={visible ? "text" : "password"} autoComplete="current-password" disabled={isSubmitting} aria-invalid={!!errors.password} aria-describedby={[errors.password ? `${uid}-pe` : "", capsLock ? `${uid}-caps` : ""].filter(Boolean).join(" ") || undefined} onKeyDown={trackCaps} onKeyUp={trackCaps} {...register("password", { onBlur: () => setCapsLock(false) })} />
          <button type="button" className="lg-eye" aria-label={visible ? "Hide password" : "Show password"} aria-pressed={visible} onClick={() => setVisible((v) => !v)}>
            {visible ? <EyeOff aria-hidden="true" size={18} /> : <Eye aria-hidden="true" size={18} />}
          </button>
        </div>
        {capsLock && <p id={`${uid}-caps`} className="lg-hint">Caps Lock is on.</p>}
        {errors.password && <p id={`${uid}-pe`} role="alert" className="lg-error">{errors.password.message}</p>}
      </div>

      <button className="lg-submit" type="submit" disabled={isSubmitting}>
        {isSubmitting ? <><LoaderCircle aria-hidden="true" size={17} className="ws-spin" /> Signing in…</> : "Sign in"}
      </button>
      <p className="lg-secure">Authorized personnel only. Access is authenticated and role-based.</p>
    </form>
  );
}
