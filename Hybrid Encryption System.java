import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;

/**
 * Hybrid Encryption System Using AES and RSA
 *
 * Working:
 *  1. User uploads a file.
 *  2. System generates a random AES-256 secret key.
 *  3. AES (GCM mode) encrypts the file.
 *  4. RSA (2048-bit, OAEP) encrypts the AES key with the receiver's PUBLIC key.
 *  5. During decryption, RSA PRIVATE key recovers the AES key, and AES restores the file.
 *
 * Encrypted file format (.henc):
 *  [4 bytes: length of RSA-encrypted AES key][RSA-encrypted AES key][12 bytes IV][AES-GCM ciphertext]
 */
public class SecurePortal {

    // ================= Portal login (change these) =================
    static final String USERNAME = "shahnawaz";
    static final String PASSWORD = "1023";

    // ================= Theme colors =================
    static final Color BLUE       = new Color(21, 101, 192);
    static final Color DARK_BLUE  = new Color(13, 71, 161);
    static final Color LIGHT_BLUE = new Color(227, 242, 253);
    static final Color GREEN      = new Color(46, 125, 50);
    static final Color WHITE      = Color.WHITE;
    static final Color TEXT       = new Color(33, 33, 33);
    static final Font  TITLE_FONT = new Font("Segoe UI", Font.BOLD, 22);
    static final Font  LABEL_FONT = new Font("Segoe UI", Font.BOLD, 13);
    static final Font  INPUT_FONT = new Font("Segoe UI", Font.PLAIN, 14);
    static final Font  MONO_FONT  = new Font("Consolas", Font.PLAIN, 12);

    static final String AES_MODE = "AES/GCM/NoPadding";
    static final String RSA_MODE = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    static final int AES_KEY_BITS = 256;
    static final int RSA_KEY_BITS = 2048;
    static final int IV_LEN = 12;

    // =====================================================================
    //                    HYBRID ENCRYPTION LOGIC (AES + RSA)
    // =====================================================================

    /** Generates an RSA key pair (public + private). */
    static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(RSA_KEY_BITS, new SecureRandom());
        return gen.generateKeyPair();
    }

    /** Step 2: generate a fresh random AES-256 secret key. */
    static SecretKey generateAesKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(AES_KEY_BITS, new SecureRandom());
        return kg.generateKey();
    }

    /** Step 3: AES-GCM encrypt data. Returns IV + ciphertext. */
    static byte[] aesEncrypt(byte[] data, SecretKey key) throws Exception {
        byte[] iv = new byte[IV_LEN];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance(AES_MODE);
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] enc = c.doFinal(data);
        byte[] out = new byte[IV_LEN + enc.length];
        System.arraycopy(iv, 0, out, 0, IV_LEN);
        System.arraycopy(enc, 0, out, IV_LEN, enc.length);
        return out;
    }

    static byte[] aesDecrypt(byte[] ivAndCipher, SecretKey key) throws Exception {
        Cipher c = Cipher.getInstance(AES_MODE);
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, ivAndCipher, 0, IV_LEN));
        return c.doFinal(ivAndCipher, IV_LEN, ivAndCipher.length - IV_LEN);
    }

    /** Step 4: RSA encrypts the AES key using the PUBLIC key. */
    static byte[] rsaEncrypt(byte[] data, PublicKey pub) throws Exception {
        Cipher c = Cipher.getInstance(RSA_MODE);
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(data);
    }

    /** Step 5: RSA recovers the AES key using the PRIVATE key. */
    static byte[] rsaDecrypt(byte[] data, PrivateKey priv) throws Exception {
        Cipher c = Cipher.getInstance(RSA_MODE);
        c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(data);
    }

    /** Full hybrid encryption. Log receives each step for display. */
    static byte[] hybridEncrypt(byte[] plain, PublicKey pub, Log log) throws Exception {
        log.add("Step 1: Input loaded (" + plain.length + " bytes)");
        SecretKey aesKey = generateAesKey();
        log.add("Step 2: Random AES-256 key generated");
        byte[] ivAndCipher = aesEncrypt(plain, aesKey);
        log.add("Step 3: Data encrypted with AES-256-GCM");
        byte[] encKey = rsaEncrypt(aesKey.getEncoded(), pub);
        log.add("Step 4: AES key encrypted with RSA-" + RSA_KEY_BITS + " public key");

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(bos);
        dos.writeInt(encKey.length);
        dos.write(encKey);
        dos.write(ivAndCipher);
        dos.flush();
        log.add("Package created: [RSA-encrypted key + IV + AES ciphertext]");
        return bos.toByteArray();
    }

    /** Full hybrid decryption. */
    static byte[] hybridDecrypt(byte[] pkg, PrivateKey priv, Log log) throws Exception {
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(pkg));
        int keyLen = dis.readInt();
        if (keyLen <= 0 || keyLen > 1024) throw new IllegalArgumentException("Invalid encrypted package");
        byte[] encKey = new byte[keyLen];
        dis.readFully(encKey);
        byte[] ivAndCipher = dis.readAllBytes();
        log.add("Encrypted package read (" + pkg.length + " bytes)");

        byte[] aesBytes = rsaDecrypt(encKey, priv);
        log.add("Step 5a: AES key recovered with RSA private key");
        byte[] plain = aesDecrypt(ivAndCipher, new SecretKeySpec(aesBytes, "AES"));
        log.add("Step 5b: Original data restored with AES (integrity verified)");
        return plain;
    }

    // ---------- Key save / load (Base64 text files) ----------
    static void saveKey(Key key, File f) throws Exception {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(key.getEncoded());
        Files.write(f.toPath(), b64.getBytes(StandardCharsets.UTF_8));
    }

    static byte[] readKeyBytes(File f) throws Exception {
        String s = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).replaceAll("\\s", "");
        return Base64.getDecoder().decode(s);
    }

    static PublicKey loadPublicKey(File f) throws Exception {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(readKeyBytes(f)));
    }

    static PrivateKey loadPrivateKey(File f) throws Exception {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(readKeyBytes(f)));
    }

    // ---------- Simple process log (shows the proposal's working steps) ----------
    static class Log {
        final JTextArea area;
        Log(JTextArea area) { this.area = area; }
        void add(String s) {
            String t = new SimpleDateFormat("HH:mm:ss").format(new Date());
            area.append("[" + t + "]  " + s + "\n");
            area.setCaretPosition(area.getDocument().getLength());
        }
        void line() { area.append("------------------------------------------------------------\n"); }
    }

    // =====================================================================
    //                          STYLED COMPONENTS
    // =====================================================================
    static JButton blueButton(String text) {
        JButton b = new JButton(text);
        b.setFont(LABEL_FONT);
        b.setBackground(BLUE);
        b.setForeground(WHITE);
        b.setFocusPainted(false);
        b.setBorderPainted(false);
        b.setOpaque(true);
        b.setCursor(new Cursor(Cursor.HAND_CURSOR));
        b.setBorder(new EmptyBorder(10, 18, 10, 18));
        b.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseEntered(java.awt.event.MouseEvent e) { b.setBackground(DARK_BLUE); }
            public void mouseExited(java.awt.event.MouseEvent e)  { b.setBackground(BLUE); }
        });
        return b;
    }

    static JButton whiteButton(String text) {
        JButton b = new JButton(text);
        b.setFont(LABEL_FONT);
        b.setBackground(WHITE);
        b.setForeground(BLUE);
        b.setFocusPainted(false);
        b.setOpaque(true);
        b.setCursor(new Cursor(Cursor.HAND_CURSOR));
        b.setBorder(new CompoundBorder(new LineBorder(WHITE, 1), new EmptyBorder(6, 16, 6, 16)));
        return b;
    }

    static void styleField(JTextField f) {
        f.setFont(INPUT_FONT);
        f.setForeground(TEXT);
        f.setBackground(WHITE);
        f.setBorder(new CompoundBorder(new LineBorder(new Color(144, 202, 249), 1, true),
                                       new EmptyBorder(8, 10, 8, 10)));
    }

    static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setFont(LABEL_FONT);
        l.setForeground(DARK_BLUE);
        return l;
    }

    static JTextArea textArea(int rows) {
        JTextArea a = new JTextArea(rows, 40);
        a.setFont(INPUT_FONT);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setBorder(new EmptyBorder(8, 10, 8, 10));
        return a;
    }

    static JTextArea logArea() {
        JTextArea a = new JTextArea(6, 40);
        a.setFont(MONO_FONT);
        a.setEditable(false);
        a.setBackground(new Color(245, 248, 252));
        a.setForeground(new Color(30, 60, 110));
        a.setBorder(new EmptyBorder(6, 8, 6, 8));
        return a;
    }

    static JScrollPane scroll(JTextArea a) {
        JScrollPane s = new JScrollPane(a);
        s.setBorder(new LineBorder(new Color(144, 202, 249), 1, true));
        return s;
    }

    static JPanel header(String title, String subtitle) {
        JPanel h = new JPanel(new GridLayout(2, 1));
        h.setBackground(BLUE);
        h.setBorder(new EmptyBorder(18, 25, 18, 25));
        JLabel t = new JLabel(title);
        t.setFont(TITLE_FONT);
        t.setForeground(WHITE);
        JLabel s = new JLabel(subtitle);
        s.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        s.setForeground(new Color(187, 222, 251));
        h.add(t);
        h.add(s);
        return h;
    }

    static void message(Component parent, String msg, boolean error) {
        JOptionPane.showMessageDialog(parent, msg, error ? "Error" : "Success",
                error ? JOptionPane.ERROR_MESSAGE : JOptionPane.INFORMATION_MESSAGE);
    }

    /** Row with a read-only path field and a Browse button. */
    static JPanel fileRow(JTextField field, JButton browse) {
        styleField(field);
        field.setEditable(false);
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setBackground(WHITE);
        row.add(field, BorderLayout.CENTER);
        row.add(browse, BorderLayout.EAST);
        return row;
    }

    static void pickFile(JFrame frame, JTextField target, String title) {
        JFileChooser ch = new JFileChooser();
        ch.setDialogTitle(title);
        if (!target.getText().isEmpty()) ch.setCurrentDirectory(new File(target.getText()).getParentFile());
        if (ch.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION)
            target.setText(ch.getSelectedFile().getAbsolutePath());
    }

    static GridBagConstraints gbc() {
        GridBagConstraints c = new GridBagConstraints();
        c.fill = GridBagConstraints.HORIZONTAL;
        c.gridx = 0;
        c.weightx = 1;
        return c;
    }

    // =====================================================================
    //                              LOGIN
    // =====================================================================
    static void showLogin() {
        JFrame frame = new JFrame("Hybrid Encryption System - Login");
        frame.setLayout(new BorderLayout());
        frame.getContentPane().setBackground(WHITE);
        frame.add(header("🔒  Hybrid Encryption System", "AES + RSA  •  Please sign in"), BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBackground(WHITE);
        form.setBorder(new EmptyBorder(25, 35, 25, 35));
        GridBagConstraints c = gbc();

        JTextField userField = new JTextField();
        JPasswordField passField = new JPasswordField();
        styleField(userField);
        styleField(passField);
        JButton loginBtn = blueButton("LOGIN");

        c.gridy = 0; c.insets = new Insets(0, 0, 5, 0);  form.add(label("Username"), c);
        c.gridy = 1; c.insets = new Insets(0, 0, 15, 0); form.add(userField, c);
        c.gridy = 2; c.insets = new Insets(0, 0, 5, 0);  form.add(label("Password"), c);
        c.gridy = 3; c.insets = new Insets(0, 0, 22, 0); form.add(passField, c);
        c.gridy = 4; c.insets = new Insets(0, 0, 0, 0);  form.add(loginBtn, c);

        loginBtn.addActionListener(e -> {
            String u = userField.getText().trim();
            String p = new String(passField.getPassword());
            if (u.equals(USERNAME) && p.equals(PASSWORD)) {
                frame.dispose();
                showDashboard(u);
            } else {
                message(frame, "Invalid username or password!", true);
            }
        });
        frame.getRootPane().setDefaultButton(loginBtn);

        frame.add(form, BorderLayout.CENTER);
        frame.setSize(420, 400);
        frame.setResizable(false);
        frame.setLocationRelativeTo(null);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setVisible(true);
    }

    // =====================================================================
    //                             DASHBOARD
    // =====================================================================
    static void showDashboard(String user) {
        JFrame frame = new JFrame("Hybrid Encryption System (AES + RSA)");
        frame.setLayout(new BorderLayout());
        frame.getContentPane().setBackground(WHITE);

        JPanel top = header("🔒  Hybrid Encryption System",
                "Welcome, " + user + "  •  AES-256 encrypts data  •  RSA-2048 protects the AES key");
        JPanel topBar = new JPanel(new BorderLayout());
        topBar.setBackground(BLUE);
        JButton logout = whiteButton("Logout");
        JPanel logoutWrap = new JPanel(new GridBagLayout());
        logoutWrap.setBackground(BLUE);
        logoutWrap.setBorder(new EmptyBorder(0, 0, 0, 25));
        logoutWrap.add(logout);
        topBar.add(top, BorderLayout.CENTER);
        topBar.add(logoutWrap, BorderLayout.EAST);
        logout.addActionListener(e -> { frame.dispose(); showLogin(); });

        UIManager.put("TabbedPane.selected", BLUE);
        JTabbedPane tabs = new JTabbedPane();
        tabs.setFont(LABEL_FONT);
        tabs.setBackground(LIGHT_BLUE);
        tabs.setForeground(DARK_BLUE);
        tabs.addTab("  1. RSA Key Management  ", keysPanel(frame));
        tabs.addTab("  2. File Encryption  ", filePanel(frame));
        tabs.addTab("  3. Text Encryption  ", textPanel(frame));
        tabs.addTab("  How It Works  ", aboutPanel());
        tabs.addChangeListener(e -> colorTabs(tabs));
        colorTabs(tabs);

        JPanel body = new JPanel(new BorderLayout());
        body.setBackground(WHITE);
        body.setBorder(new EmptyBorder(15, 20, 15, 20));
        body.add(tabs);

        JLabel footer = new JLabel("Hybrid Encryption  •  AES-256-GCM + RSA-2048-OAEP  •  All processing is done locally",
                SwingConstants.CENTER);
        footer.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        footer.setForeground(WHITE);
        footer.setOpaque(true);
        footer.setBackground(DARK_BLUE);
        footer.setBorder(new EmptyBorder(8, 0, 8, 0));

        frame.add(topBar, BorderLayout.NORTH);
        frame.add(body, BorderLayout.CENTER);
        frame.add(footer, BorderLayout.SOUTH);
        frame.setSize(900, 680);
        frame.setLocationRelativeTo(null);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setVisible(true);
    }

    static void colorTabs(JTabbedPane tabs) {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            boolean sel = i == tabs.getSelectedIndex();
            tabs.setBackgroundAt(i, sel ? BLUE : LIGHT_BLUE);
            tabs.setForegroundAt(i, sel ? WHITE : DARK_BLUE);
        }
    }

    // ---------- Tab 1: RSA key pair generation ----------
    static JPanel keysPanel(JFrame frame) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(WHITE);
        panel.setBorder(new EmptyBorder(15, 15, 15, 15));
        GridBagConstraints c = gbc();

        JLabel info = new JLabel("<html>Generate an RSA key pair. Share the <b>public key</b> with anyone who wants to send you "
                + "encrypted files. Keep the <b>private key</b> secret — it is the only way to decrypt.</html>");
        info.setFont(INPUT_FONT);
        info.setForeground(TEXT);

        JTextArea pubArea = textArea(5);
        pubArea.setFont(MONO_FONT);
        pubArea.setEditable(false);
        pubArea.setBackground(LIGHT_BLUE);
        JTextArea privArea = textArea(5);
        privArea.setFont(MONO_FONT);
        privArea.setEditable(false);
        privArea.setBackground(new Color(255, 243, 224));

        JButton genBtn = blueButton("🔑  Generate RSA-2048 Key Pair");
        JLabel status = new JLabel("No keys generated yet.");
        status.setFont(INPUT_FONT);
        status.setForeground(DARK_BLUE);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        btnRow.setBackground(WHITE);
        btnRow.add(genBtn);
        btnRow.add(Box.createHorizontalStrut(15));
        btnRow.add(status);

        c.gridy = 0; c.insets = new Insets(0, 0, 12, 0); panel.add(info, c);
        c.gridy = 1; c.insets = new Insets(0, 0, 15, 0); panel.add(btnRow, c);
        c.gridy = 2; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("Public Key (public.key) — share this"), c);
        c.gridy = 3; c.insets = new Insets(0, 0, 12, 0); c.fill = GridBagConstraints.BOTH; c.weighty = 1;
        panel.add(scroll(pubArea), c);
        c.gridy = 4; c.insets = new Insets(0, 0, 5, 0);  c.fill = GridBagConstraints.HORIZONTAL; c.weighty = 0;
        panel.add(label("Private Key (private.key) — keep secret!"), c);
        c.gridy = 5; c.insets = new Insets(0, 0, 0, 0);  c.fill = GridBagConstraints.BOTH; c.weighty = 1;
        panel.add(scroll(privArea), c);

        genBtn.addActionListener(e -> {
            JFileChooser ch = new JFileChooser();
            ch.setDialogTitle("Choose folder to save public.key and private.key");
            ch.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if (ch.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
            File dir = ch.getSelectedFile();
            File pubF = new File(dir, "public.key");
            File privF = new File(dir, "private.key");
            if ((pubF.exists() || privF.exists()) && JOptionPane.showConfirmDialog(frame,
                    "Key files already exist in this folder. Overwrite?\n(Files encrypted with the old key cannot be decrypted with the new one.)",
                    "Overwrite keys?", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
            try {
                KeyPair kp = generateRsaKeyPair();
                saveKey(kp.getPublic(), pubF);
                saveKey(kp.getPrivate(), privF);
                pubArea.setText(new String(Files.readAllBytes(pubF.toPath()), StandardCharsets.UTF_8));
                privArea.setText(new String(Files.readAllBytes(privF.toPath()), StandardCharsets.UTF_8));
                status.setText("✔  Keys saved in: " + dir.getName());
                message(frame, "RSA key pair generated!\n\nPublic key:  " + pubF.getAbsolutePath()
                        + "\nPrivate key: " + privF.getAbsolutePath(), false);
            } catch (Exception ex) {
                message(frame, "Error: " + ex.getMessage(), true);
            }
        });
        return panel;
    }

    // ---------- Tab 2: Hybrid file encryption ----------
    static JPanel filePanel(JFrame frame) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(WHITE);
        panel.setBorder(new EmptyBorder(15, 20, 15, 20));
        GridBagConstraints c = gbc();

        JTextField filePath = new JTextField();
        JTextField pubPath = new JTextField();
        JTextField privPath = new JTextField();
        JButton browseFile = blueButton("Browse...");
        JButton browsePub = blueButton("Browse...");
        JButton browsePriv = blueButton("Browse...");
        JButton encBtn = blueButton("🔒  Encrypt File (uses Public Key)");
        JButton decBtn = blueButton("🔓  Decrypt File (uses Private Key)");

        JTextArea logA = logArea();
        Log log = new Log(logA);

        JPanel btnRow = new JPanel(new GridLayout(1, 2, 15, 0));
        btnRow.setBackground(WHITE);
        btnRow.add(encBtn);
        btnRow.add(decBtn);

        int y = 0;
        c.gridy = y++; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("1. Choose File (any file to encrypt, or a .henc file to decrypt)"), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 12, 0); panel.add(fileRow(filePath, browseFile), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("2. Receiver's Public Key (for encryption)"), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 12, 0); panel.add(fileRow(pubPath, browsePub), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("3. Your Private Key (for decryption)"), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 15, 0); panel.add(fileRow(privPath, browsePriv), c);
        c.gridy = y++; c.insets = new Insets(0, 0, 12, 0); panel.add(btnRow, c);
        c.gridy = y++; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("Process Log"), c);
        c.gridy = y;   c.insets = new Insets(0, 0, 0, 0);  c.fill = GridBagConstraints.BOTH; c.weighty = 1;
        panel.add(scroll(logA), c);

        browseFile.addActionListener(e -> pickFile(frame, filePath, "Choose file"));
        browsePub.addActionListener(e -> pickFile(frame, pubPath, "Choose public.key"));
        browsePriv.addActionListener(e -> pickFile(frame, privPath, "Choose private.key"));

        encBtn.addActionListener(e -> {
            if (filePath.getText().isEmpty()) { message(frame, "Please choose a file.", true); return; }
            if (pubPath.getText().isEmpty())  { message(frame, "Please choose the public key file.", true); return; }
            try {
                File in = new File(filePath.getText());
                PublicKey pub = loadPublicKey(new File(pubPath.getText()));
                log.line();
                log.add("ENCRYPT: " + in.getName());
                byte[] pkg = hybridEncrypt(Files.readAllBytes(in.toPath()), pub, log);
                File out = new File(in.getPath() + ".henc");
                Files.write(out.toPath(), pkg);
                log.add("✔ Saved: " + out.getName());
                message(frame, "File encrypted with AES + RSA!\nSaved as: " + out.getAbsolutePath(), false);
            } catch (Exception ex) {
                log.add("✖ Error: " + ex.getMessage());
                message(frame, "Encryption failed. Make sure you selected a valid public.key file.\n" + ex.getMessage(), true);
            }
        });

        decBtn.addActionListener(e -> {
            if (filePath.getText().isEmpty()) { message(frame, "Please choose an encrypted (.henc) file.", true); return; }
            if (privPath.getText().isEmpty()) { message(frame, "Please choose your private key file.", true); return; }
            try {
                File in = new File(filePath.getText());
                PrivateKey priv = loadPrivateKey(new File(privPath.getText()));
                log.line();
                log.add("DECRYPT: " + in.getName());
                byte[] plain = hybridDecrypt(Files.readAllBytes(in.toPath()), priv, log);
                String name = in.getName().endsWith(".henc")
                        ? in.getName().substring(0, in.getName().length() - 5) : in.getName();
                File out = new File(in.getParentFile(), "decrypted_" + name);
                Files.write(out.toPath(), plain);
                log.add("✔ Saved: " + out.getName());
                message(frame, "File decrypted!\nSaved as: " + out.getAbsolutePath(), false);
            } catch (Exception ex) {
                log.add("✖ Failed: wrong private key or damaged file");
                message(frame, "Wrong private key or damaged file!", true);
            }
        });
        return panel;
    }

    // ---------- Tab 3: Hybrid text encryption ----------
    static JPanel textPanel(JFrame frame) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(WHITE);
        panel.setBorder(new EmptyBorder(15, 15, 15, 15));
        GridBagConstraints c = gbc();

        JTextArea input = textArea(5);
        JTextArea output = textArea(5);
        output.setEditable(false);
        output.setBackground(LIGHT_BLUE);
        JTextField pubPath = new JTextField();
        JTextField privPath = new JTextField();
        JButton browsePub = blueButton("Public Key...");
        JButton browsePriv = blueButton("Private Key...");
        JButton encBtn = blueButton("Encrypt");
        JButton decBtn = blueButton("Decrypt");
        JButton copyBtn = blueButton("Copy Output");

        JPanel keys = new JPanel(new GridLayout(1, 2, 12, 0));
        keys.setBackground(WHITE);
        keys.add(fileRow(pubPath, browsePub));
        keys.add(fileRow(privPath, browsePriv));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        controls.setBackground(WHITE);
        controls.add(encBtn);
        controls.add(decBtn);
        controls.add(copyBtn);

        JTextArea dummy = logArea(); // text tab does not show log, but hybrid functions need one
        Log log = new Log(dummy);

        c.gridy = 0; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("Enter text (or paste encrypted Base64 text to decrypt)"), c);
        c.gridy = 1; c.insets = new Insets(0, 0, 12, 0); c.fill = GridBagConstraints.BOTH; c.weighty = 1; panel.add(scroll(input), c);
        c.gridy = 2; c.insets = new Insets(0, 0, 10, 0); c.fill = GridBagConstraints.HORIZONTAL; c.weighty = 0; panel.add(keys, c);
        c.gridy = 3; c.insets = new Insets(0, 0, 12, 0); panel.add(controls, c);
        c.gridy = 4; c.insets = new Insets(0, 0, 5, 0);  panel.add(label("Result"), c);
        c.gridy = 5; c.insets = new Insets(0, 0, 0, 0);  c.fill = GridBagConstraints.BOTH; c.weighty = 1; panel.add(scroll(output), c);

        browsePub.addActionListener(e -> pickFile(frame, pubPath, "Choose public.key"));
        browsePriv.addActionListener(e -> pickFile(frame, privPath, "Choose private.key"));

        encBtn.addActionListener(e -> {
            if (pubPath.getText().isEmpty()) { message(frame, "Please choose the public key file.", true); return; }
            try {
                PublicKey pub = loadPublicKey(new File(pubPath.getText()));
                byte[] pkg = hybridEncrypt(input.getText().getBytes(StandardCharsets.UTF_8), pub, log);
                output.setText(Base64.getEncoder().encodeToString(pkg));
            } catch (Exception ex) {
                message(frame, "Error: " + ex.getMessage(), true);
            }
        });
        decBtn.addActionListener(e -> {
            if (privPath.getText().isEmpty()) { message(frame, "Please choose your private key file.", true); return; }
            try {
                PrivateKey priv = loadPrivateKey(new File(privPath.getText()));
                byte[] pkg = Base64.getDecoder().decode(input.getText().replaceAll("\\s", ""));
                output.setText(new String(hybridDecrypt(pkg, priv, log), StandardCharsets.UTF_8));
            } catch (Exception ex) {
                message(frame, "Wrong private key or invalid encrypted text!", true);
            }
        });
        copyBtn.addActionListener(e -> {
            output.selectAll();
            output.copy();
            message(frame, "Result copied to clipboard.", false);
        });
        return panel;
    }

    // ---------- Tab 4: How it works ----------
    static JPanel aboutPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(WHITE);
        panel.setBorder(new EmptyBorder(15, 20, 15, 20));
        String html = "<html><body style='font-family:Segoe UI;font-size:12px;color:#212121'>"
                + "<h2 style='color:#0d47a1'>Hybrid Encryption System Using AES and RSA</h2>"
                + "<p>AES is fast and suited for large files, but both sides need the same secret key. "
                + "RSA solves key sharing with a public/private key pair, but is slow for big data. "
                + "Hybrid encryption combines both: <b>AES encrypts the file</b>, and <b>RSA encrypts the AES key</b>.</p>"
                + "<h3 style='color:#1565c0'>Encryption</h3><ol>"
                + "<li>User uploads a file.</li>"
                + "<li>System generates a random AES-256 secret key.</li>"
                + "<li>AES-256-GCM encrypts the file.</li>"
                + "<li>RSA-2048 (OAEP) encrypts the AES key using the receiver's public key.</li>"
                + "<li>Output (.henc) = RSA-encrypted AES key + IV + encrypted file.</li></ol>"
                + "<h3 style='color:#1565c0'>Decryption</h3><ol>"
                + "<li>RSA private key recovers the AES key.</li>"
                + "<li>AES restores the original file (GCM also verifies the file was not tampered with).</li></ol>"
                + "<h3 style='color:#1565c0'>Algorithms</h3><ul>"
                + "<li>AES-256 in GCM mode (confidentiality + integrity)</li>"
                + "<li>RSA-2048 with OAEP-SHA256 padding</li>"
                + "<li>A new AES key is generated for every file</li></ul>"
                + "</body></html>";
        JEditorPane pane = new JEditorPane("text/html", html);
        pane.setEditable(false);
        pane.setBorder(new EmptyBorder(5, 5, 5, 5));
        JScrollPane sp = new JScrollPane(pane);
        sp.setBorder(new LineBorder(new Color(144, 202, 249), 1, true));
        panel.add(sp);
        return panel;
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception ignored) { }
        SwingUtilities.invokeLater(SecurePortal::showLogin);
    }
}
