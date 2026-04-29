using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecurityLearningLab.Views
{
    public partial class HomePage : UserControl
    {
        private readonly MainWindow _mainWindow;

        public HomePage(MainWindow mainWindow)
        {
            InitializeComponent();
            _mainWindow = mainWindow;
        }

        private void Encoding_Click(object sender, MouseButtonEventArgs e)
        {
            _mainWindow.ShowEncoding();
        }

        private void Encryption_Click(object sender, MouseButtonEventArgs e)
        {
            _mainWindow.ShowEncryption();
        }

        private void Hashing_Click(object sender, MouseButtonEventArgs e)
        {
            _mainWindow.ShowHashing();
        }

        private void Card_MouseEnter(object sender, MouseEventArgs e)
        {
            if (sender is System.Windows.Controls.Border border)
            {
                border.Background = (SolidColorBrush)Application.Current.Resources["CardHoverBrush"];
                border.RenderTransform = new ScaleTransform(1.02, 1.02);
                border.RenderTransformOrigin = new Point(0.5, 0.5);
            }
        }

        private void Card_MouseLeave(object sender, MouseEventArgs e)
        {
            if (sender is System.Windows.Controls.Border border)
            {
                border.Background = (SolidColorBrush)Application.Current.Resources["CardBrush"];
                border.RenderTransform = null;
            }
        }
    }
}
