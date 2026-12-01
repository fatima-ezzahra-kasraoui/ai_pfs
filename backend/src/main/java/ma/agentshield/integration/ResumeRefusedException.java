package ma.agentshield.integration;

/** Le service IA refuse la reprise (409) : parametres differents de ceux de l'action suspendue. */
public class ResumeRefusedException extends RuntimeException {

    public ResumeRefusedException() {
        super("Reprise refusee par le service IA.");
    }
}
