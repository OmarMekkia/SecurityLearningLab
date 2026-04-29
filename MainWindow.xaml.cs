using System.Windows;
using SecurityLearningLab.Views;

namespace SecurityLearningLab;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        ShowHome();
    }

    public void ShowHome()
    {
        MainContent.Content = new HomePage(this);
    }

    public void ShowEncoding()
    {
        MainContent.Content = new EncodingView(this);
    }

    public void ShowEncryption()
    {
        MainContent.Content = new EncryptionView(this);
    }

    public void ShowHashing()
    {
        MainContent.Content = new HashingView(this);
    }
}