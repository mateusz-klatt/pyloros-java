package ie.klatt.pyloros;

/**
 * Shows the prompt in the interactive UI. Return normally only after the
 * prompt is actually displayed; the binding then acknowledges it. Throw to
 * report a display failure: the attempt is cancelled without an ACK and ends
 * as {@link Outcome#DISPLAY_FAILED}. Never return after merely queueing the
 * UI work. Called at most once per prompt, on the thread that drives the
 * attempt.
 */
@FunctionalInterface
public interface PromptHandler {
    /**
     * Displays the authentication prompt and returns only after it is visible to the user.
     *
     * @param prompt verified prompt metadata to render
     * @throws Exception if the prompt could not be displayed
     */
    void display(Prompt prompt) throws Exception;
}
