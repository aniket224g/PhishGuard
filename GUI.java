import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.*;
import java.net.URI;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

public class GUI extends JFrame implements ActionListener {

    private JTextField urlField;
    private JButton analyzeButton;
    private JButton openButton;

    private JTextArea reportArea;

    private JLabel statusLabel;
    private JLabel totalScansLabel;
    private JLabel safeLabel;
    private JLabel phishingLabel;
    private JLabel timeLabel;

    private JProgressBar scanProgress;
    private JProgressBar threatMeter;

    private JTable historyTable;
    private DefaultTableModel tableModel;

    private RiskCalculator calculator = new RiskCalculator();

    private int totalScans = 0;
    private int safeCount = 0;
    private int phishingCount = 0;
    private String lastSafeUrl = "";

    public GUI() {

        setTitle("PhishGuard - Phishing Link Detector");
        setSize(1000, 750);
        setLocationRelativeTo(null);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);

        Container c = getContentPane();
        c.setLayout(null);
        c.setBackground(new Color(15, 23, 42));

        // TITLE
        JLabel title = new JLabel("PhishGuard - Phishing Link Detector");
        title.setFont(new Font("Arial", Font.BOLD, 30));
        title.setForeground(Color.WHITE);
        title.setBounds(230, 20, 560, 40);
        c.add(title);

        JLabel subtitle = new JLabel("Analyze URLs and detect phishing websites");
        subtitle.setFont(new Font("Arial", Font.PLAIN, 16));
        subtitle.setForeground(Color.LIGHT_GRAY);
        subtitle.setBounds(320, 60, 350, 20);
        c.add(subtitle);

        // DASHBOARD STATS
        totalScansLabel = createCardLabel("Total Scans : 0");
        totalScansLabel.setBounds(70, 110, 220, 50);
        c.add(totalScansLabel);

        safeLabel = createCardLabel("Safe : 0");
        safeLabel.setBounds(370, 110, 220, 50);
        c.add(safeLabel);

        phishingLabel = createCardLabel("Phishing : 0");
        phishingLabel.setBounds(670, 110, 220, 50);
        c.add(phishingLabel);

        // URL INPUT
        JLabel urlLabel = new JLabel("Enter URL:");
        urlLabel.setForeground(Color.WHITE);
        urlLabel.setFont(new Font("Arial", Font.BOLD, 18));
        urlLabel.setBounds(60, 200, 120, 30);
        c.add(urlLabel);

        urlField = new JTextField();
        urlField.setFont(new Font("Arial", Font.PLAIN, 16));
        urlField.setBounds(180, 200, 550, 35);
        c.add(urlField);

        analyzeButton = new JButton("SCAN URL");
        analyzeButton.setFont(new Font("Arial", Font.BOLD, 15));
        analyzeButton.setBounds(760, 198, 150, 40);
        analyzeButton.addActionListener(this);
        c.add(analyzeButton);

        // PROGRESS BAR
        JLabel progressLabel = new JLabel("Scan Progress");
        progressLabel.setForeground(Color.WHITE);
        progressLabel.setBounds(60, 255, 200, 20);
        c.add(progressLabel);

        scanProgress = new JProgressBar(0, 100);
        scanProgress.setBounds(180, 255, 550, 25);
        scanProgress.setStringPainted(true);
        c.add(scanProgress);

        // THREAT METER
        JLabel threatLabel = new JLabel("Threat Meter");
        threatLabel.setForeground(Color.WHITE);
        threatLabel.setBounds(60, 295, 200, 20);
        c.add(threatLabel);

        threatMeter = new JProgressBar(0, 100);
        threatMeter.setBounds(180, 295, 550, 30);
        threatMeter.setStringPainted(true);
        c.add(threatMeter);

        // STATUS
        statusLabel = new JLabel("Waiting for Scan...");
        statusLabel.setForeground(Color.YELLOW);
        statusLabel.setFont(new Font("Arial", Font.BOLD, 24));
        statusLabel.setBounds(320, 340, 390, 35);
        c.add(statusLabel);

        // OPEN WEBSITE BUTTON (Hidden until a safe URL is scanned)
        openButton = new JButton("OPEN WEBSITE");
        openButton.setFont(new Font("Arial", Font.BOLD, 14));
        openButton.setBackground(new Color(34, 197, 94));
        openButton.setForeground(Color.WHITE);
        openButton.setFocusPainted(false);
        openButton.setBounds(730, 340, 180, 35);
        openButton.setVisible(false);
        openButton.addActionListener(ev -> openInBrowser());
        c.add(openButton);

        // TIMESTAMP
        timeLabel = new JLabel("Last Scan: Not Available");
        timeLabel.setForeground(Color.WHITE);
        timeLabel.setBounds(60, 380, 400, 25);
        c.add(timeLabel);

        // REPORT AREA
        reportArea = new JTextArea();
        reportArea.setEditable(false);
        reportArea.setFont(new Font("Consolas", Font.PLAIN, 14));

        JScrollPane reportScroll = new JScrollPane(reportArea);
        reportScroll.setBounds(50, 420, 430, 220);
        c.add(reportScroll);

        // HISTORY TABLE
        String[] columns = { "URL", "Score", "Result" };
        tableModel = new DefaultTableModel(columns, 0);
        historyTable = new JTable(tableModel);

        JScrollPane tableScroll = new JScrollPane(historyTable);
        tableScroll.setBounds(520, 420, 420, 220);
        c.add(tableScroll);

        setVisible(true);
    }

    private JLabel createCardLabel(String text) {
        JLabel label = new JLabel(text, SwingConstants.CENTER);
        label.setOpaque(true);
        label.setBackground(new Color(30, 41, 59));
        label.setForeground(Color.WHITE);
        label.setFont(new Font("Arial", Font.BOLD, 18));
        return label;
    }

    private void openInBrowser() {
        if (lastSafeUrl.isEmpty()) return;
        try {
            String target = (lastSafeUrl.startsWith("http://") || lastSafeUrl.startsWith("https://"))
                    ? lastSafeUrl
                    : "https://" + lastSafeUrl;
            Desktop.getDesktop().browse(new URI(target));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Could not open browser: " + ex.getMessage(),
                    "Browser Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        String url = urlField.getText().trim();

        if (url.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "Please Enter a URL",
                    "Input Error",
                    JOptionPane.ERROR_MESSAGE
            );
            return;
        }

        // Hide the open button and lock scan button while checking
        openButton.setVisible(false);
        analyzeButton.setEnabled(false);
        scanProgress.setValue(0);
        statusLabel.setForeground(Color.YELLOW);
        statusLabel.setText("Scanning URL...");

        SwingWorker<Void, Integer> worker = new SwingWorker<>() {
            private int score;
            private String result;
            private String report;

            @Override
            protected Void doInBackground() {
                publish(20);
                int rawScore = calculator.calculateRisk(url);
                score = Math.min(rawScore, 100);
                publish(60);

                result = calculator.getResult(score);
                report = calculator.generateReport(url);
                publish(100);
                return null;
            }

            @Override
            protected void process(List<Integer> chunks) {
                scanProgress.setValue(chunks.get(chunks.size() - 1));
            }

            @Override
            protected void done() {
                threatMeter.setValue(score);

                if (score < 40) {
                    threatMeter.setForeground(Color.GREEN);
                } else if (score < 70) {
                    threatMeter.setForeground(Color.ORANGE);
                } else {
                    threatMeter.setForeground(Color.RED);
                }

                if (result.equals("SAFE WEBSITE")) {
                    statusLabel.setForeground(Color.GREEN);
                    safeCount++;
                    lastSafeUrl = url;
                    openButton.setVisible(true); // Show button only for safe sites
                } else if (result.equals("SUSPICIOUS WEBSITE")) {
                    statusLabel.setForeground(Color.ORANGE);
                    phishingCount++;
                } else {
                    statusLabel.setForeground(Color.RED);
                    phishingCount++;
                }

                statusLabel.setText(result);

                totalScans++;
                totalScansLabel.setText("Total Scans : " + totalScans);
                safeLabel.setText("Safe : " + safeCount);
                phishingLabel.setText("Phishing : " + phishingCount);

                String currentTime = LocalDateTime.now()
                        .format(DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss"));
                timeLabel.setText("Last Scan : " + currentTime);

                reportArea.setText(
                        "URL ANALYSIS REPORT\n" +
                        "=================================\n\n" +
                        "URL : " + url + "\n\n" +
                        "Risk Score : " + score + "/100\n\n" +
                        "Final Result : " + result + "\n\n" +
                        report
                );

                tableModel.addRow(new Object[]{ url, score, result });
                analyzeButton.setEnabled(true);
            }
        };

        worker.execute();
    }
}