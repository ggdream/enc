package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func usage() {
	fmt.Printf("Usage:\n")
	fmt.Printf("  -e, --encrypt     Encrypt file\n")
	fmt.Printf("  -d, --decrypt     Decrypt file (for images) or play video\n")
	fmt.Printf("  -k, --key string  32-character hex key\n")
	fmt.Printf("  -o, --output      Output file (optional)\n")
}

func isImage(path string) bool {
	l := strings.ToLower(path)
	return strings.HasSuffix(l, ".png") || strings.HasSuffix(l, ".jpg") || strings.HasSuffix(l, ".jpeg") || strings.HasSuffix(l, ".webp")
}

func isVideo(path string) bool {
	l := strings.ToLower(path)
	return strings.HasSuffix(l, ".mp4") || strings.HasSuffix(l, ".mov") || strings.HasSuffix(l, ".mkv")
}

func defaultEncName(path string) string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(filepath.Base(path), ext)
	return filepath.Join(filepath.Dir(path), fmt.Sprintf("%s_enc%s", base, ext))
}

func defaultDecName(path string) string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(filepath.Base(path), ext)
	return filepath.Join(filepath.Dir(path), fmt.Sprintf("%s_dec%s", base, ext))
}

// AES CTR 加密/解密（图片）
func aesCTREncryptDecrypt(inputPath, outputPath string, key []byte) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	iv := make([]byte, aes.BlockSize) // 全0 IV
	stream := cipher.NewCTR(block, iv)

	out := make([]byte, len(data))
	stream.XORKeyStream(out, data)

	return os.WriteFile(outputPath, out, 0644)
}

// 视频加密（ffmpeg cenc-aes-ctr）
func ffmpegEncryptVideo(inputPath, outputPath string, hexKey string) error {
	kid := "0102030405060708090a0b0c0d0e0f10"
	cmd := exec.Command("ffmpeg",
		"-y",
		"-loglevel", "error",
		"-i", inputPath,
		"-c", "copy",
		"-encryption_scheme", "cenc-aes-ctr",
		"-encryption_key", hexKey,
		"-encryption_kid", kid,
		outputPath,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// 视频解密播放（ffplay）
func ffplayDecryptVideo(inputPath, hexKey string) error {
	cmd := exec.Command("ffplay",
		"-loglevel", "error",
		"-decryption_key", hexKey,
		"-loop", "0",
		inputPath,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// 视频解密保存文件（ffmpeg）
func ffmpegDecryptVideo(inputPath, outputPath, hexKey string) error {
	cmd := exec.Command("ffmpeg",
		"-y",
		"-loglevel", "error",
		"-decryption_key", hexKey,
		"-i", inputPath,
		"-c", "copy",
		outputPath,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	var encryptFlag bool
	var decryptFlag bool
	var keyHex string
	var output string

	flag.BoolVar(&encryptFlag, "e", false, "encrypt")
	flag.BoolVar(&encryptFlag, "encrypt", false, "encrypt")
	flag.BoolVar(&decryptFlag, "d", false, "decrypt")
	flag.BoolVar(&decryptFlag, "decrypt", false, "decrypt")
	flag.StringVar(&keyHex, "k", "", "32-char hex key")
	flag.StringVar(&keyHex, "key", "", "32-char hex key")
	flag.StringVar(&output, "o", "", "output file")
	flag.StringVar(&output, "output", "", "output file")
	flag.Parse()

	args := flag.Args()
	if len(args) != 1 {
		fmt.Println("Error: missing input file")
		usage()
		return
	}
	inputPath := args[0]

	if keyHex == "" || len(keyHex) != 32 {
		fmt.Println("Error: key must be 32 hex characters")
		return
	}

	key, err := hex.DecodeString(keyHex)
	if err != nil {
		fmt.Println("Error: invalid hex key")
		return
	}

	if encryptFlag == decryptFlag {
		fmt.Println("Error: specify either -e (encrypt) or -d (decrypt)")
		return
	}

	if output == "" && encryptFlag {
		output = defaultEncName(inputPath)
	}

	if encryptFlag {
		if isImage(inputPath) {
			err = aesCTREncryptDecrypt(inputPath, output, key)
			if err != nil {
				fmt.Println("Image AES CTR encryption failed:", err)
				return
			}
			fmt.Println("Image encrypted:", output)
		} else if isVideo(inputPath) {
			err = ffmpegEncryptVideo(inputPath, output, keyHex)
			if err != nil {
				fmt.Println("Video encryption failed:", err)
				return
			}
			fmt.Println("Video encrypted:", output)
		} else {
			fmt.Println("Unsupported file type")
		}
	} else if decryptFlag {
		if isImage(inputPath) {
			if output == "" {
				output = defaultDecName(inputPath)
			}
			err = aesCTREncryptDecrypt(inputPath, output, key)
			if err != nil {
				fmt.Println("Image AES CTR decryption failed:", err)
				return
			}
			fmt.Println("Image decrypted:", output)
		} else if isVideo(inputPath) {
			if flag.Lookup("o").Value.String() == "" {
				// 没有 -o 参数 → 播放
				fmt.Println("Playing encrypted video with ffplay...")
				err = ffplayDecryptVideo(inputPath, keyHex)
				if err != nil {
					fmt.Println("Video playback failed:", err)
					return
				}
			} else {
				// 有 -o 参数 → 解密保存文件
				if output == "" {
					output = defaultDecName(inputPath)
				}
				err = ffmpegDecryptVideo(inputPath, output, keyHex)
				if err != nil {
					fmt.Println("Video decryption failed:", err)
					return
				}
				fmt.Println("Video decrypted:", output)
			}
		} else {
			fmt.Println("Unsupported file type")
		}
	}
}
