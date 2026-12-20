package com.cybnexis;

import com.cybnexis.ui.fx.DesktopContext;
import com.cybnexis.ui.fx.MainController;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Rectangle2D;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.stage.Screen;
import javafx.stage.Stage;

import java.io.IOException;
import java.net.URL;
import java.util.logging.Level;
import java.util.logging.Logger;

public class AppLauncher extends Application {

    private static final Logger LOG = Logger.getLogger(AppLauncher.class.getName());
    private DesktopContext desktopContext;

    public static void main(String[] args) {
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        try {
            desktopContext = DesktopContext.create();
            URL view = AppLauncher.class.getResource(
                    "/com/cybnexis/ui/fx/MainView.fxml");
            if (view == null) {
                throw new IOException("The JavaFX main view resource is missing.");
            }
            FXMLLoader loader = new FXMLLoader(view);
            Parent root = loader.load();
            MainController controller = loader.getController();
            controller.setDesktopContext(desktopContext);

            Rectangle2D screenBounds = Screen.getPrimary().getVisualBounds();
            double initialWidth = Math.min(1440, screenBounds.getWidth() * 0.9);
            double initialHeight = Math.min(900, screenBounds.getHeight() * 0.9);
            Scene scene = new Scene(root, initialWidth, initialHeight);
            URL stylesheet = AppLauncher.class.getResource(
                    "/com/cybnexis/ui/fx/cybnexis.css");
            if (stylesheet == null) {
                throw new IOException("The JavaFX stylesheet resource is missing.");
            }
            scene.getStylesheets().add(stylesheet.toExternalForm());
            stage.setTitle("CYBNEXIS | Security Operations");
            stage.setMinWidth(Math.min(960, screenBounds.getWidth() * 0.9));
            stage.setMinHeight(Math.min(600, screenBounds.getHeight() * 0.85));
            stage.setScene(scene);
            stage.setOnCloseRequest(event -> {
                Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
                confirmation.initOwner(stage);
                confirmation.setTitle("Exit CYBNEXIS");
                confirmation.setHeaderText("Sign out and exit?");
                confirmation.setContentText(
                        "The local sign-in session will be cleared.");
                if (confirmation.showAndWait().orElse(null)
                        != javafx.scene.control.ButtonType.OK) {
                    event.consume();
                }
            });
            stage.show();
            Platform.runLater(() -> stage.setMaximized(true));
        } catch (RuntimeException | IOException ex) {
            LOG.log(Level.SEVERE, "CYBNEXIS JavaFX desktop startup failed.",
                    ex.getClass().getSimpleName());
            showStartupError();
            if (desktopContext != null) {
                desktopContext.close();
                desktopContext = null;
            }
        }
    }

    @Override
    public void stop() {
        if (desktopContext != null) {
            desktopContext.close();
            desktopContext = null;
        }
    }

    private void showStartupError() {
        Platform.runLater(() -> {
            Alert alert = new Alert(Alert.AlertType.ERROR);
            alert.setTitle("CYBNEXIS startup failed");
            alert.setHeaderText("The Central desktop could not start.");
            alert.setContentText(
                    "Verify the CENTRAL API/OIDC configuration and JavaFX resources. "
                            + "No legacy backend fallback was started.");
            alert.showAndWait();
            Platform.exit();
        });
    }
}
